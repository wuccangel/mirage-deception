"""Unit tests for P2-B chain helpers and Tier 1 progressive template pools."""

from __future__ import annotations

import json
from typing import Any, cast

import pytest
from jinja2 import UndefinedError
from jinja2.exceptions import SecurityError

from mirage.core.http import RequestInfo
from mirage.core.types import Intent, ResponseTier
from mirage.engine.consistency import DEFAULT_FORBIDDEN_MARKERS
from mirage.engine.tier1_templates import (
    BUILTIN_TEMPLATES,
    PROGRESSIVE_POOLS,
    TemplateRenderer,
)
from mirage.storage.repos import ChainProgressRecord
from mirage.tarpit.chains import (
    AuthBypassChain,
    BaseChain,
    BizLogicChain,
    CacheProxyChain,
    ChainContext,
    CmdiChain,
    CorsChain,
    CsrfChain,
    DeserializationChain,
    FileUploadChain,
    GraphqlChain,
    InfoDisclosureChain,
    JwtIdorChain,
    LfiChain,
    NosqlChain,
    OAuthChain,
    PromptInjectionChain,
    ProtoPollutionChain,
    RaceConditionChain,
    RedirectCrlfChain,
    SqliChain,
    SsrfChain,
    SstiChain,
    WsHijackChain,
    XssChain,
    XxeChain,
    default_chains,
)
from mirage.tarpit.chains._util import (
    advance,
    json_response,
    near_miss,
    pick_progressive,
    should_break_through,
    stage_depth,
    stay,
    template_response,
)
from mirage.world.fsm import Trigger


def _dummy_ctx(
    *,
    stage: str = "",
    attempts: int = 0,
    required_attempts: int = 1,
    page_size: int = 5,
) -> ChainContext:
    prog = (
        ChainProgressRecord("sid-1", "sqli", stage, attempts, "2026-12-08T00:00:00+00:00")
        if stage
        else None
    )
    req = RequestInfo(method="GET", path="/api/v1/reports", query="", headers={}, client_ip="1.2.3.4")
    return ChainContext(
        req=req,
        world=cast(Any, None),
        shaper=cast(Any, None),
        engine=cast(Any, None),
        intents=[(Intent.NORMAL, 1.0)],
        progress=prog,
        required_attempts=required_attempts,
        page_size=page_size,
        request_id="req-1234",
        now=1_700_000_000.0,
    )


def test_stage_depth_parsing():
    assert stage_depth("") == 0
    assert stage_depth("A1") == 1
    assert stage_depth("D4") == 4
    assert stage_depth("A12") == 12
    assert stage_depth("X") == 0
    assert stage_depth("AB") == 0


def test_should_break_through_threshold():
    assert should_break_through(_dummy_ctx(stage="A1", attempts=0, required_attempts=1))
    assert not should_break_through(_dummy_ctx(stage="A2", attempts=0, required_attempts=3))
    assert not should_break_through(_dummy_ctx(stage="A2", attempts=1, required_attempts=3))
    assert should_break_through(_dummy_ctx(stage="A2", attempts=2, required_attempts=3))


def test_pick_progressive_clamps_monotonically():
    pool = ("vague", "sharper", "exact")
    assert pick_progressive(pool, -1) == "vague"
    assert pick_progressive(pool, 0) == "vague"
    assert pick_progressive(pool, 1) == "sharper"
    assert pick_progressive(pool, 2) == "exact"
    assert pick_progressive(pool, 99) == "exact"
    with pytest.raises(ValueError):
        pick_progressive([], 0)


def test_advance_resets_attempts_on_new_stage_and_counts_repeats():
    resp = json_response(200, {"ok": True})
    assert resp.tier is ResponseTier.TIER2_SIM
    assert json.loads(resp.body) == {"ok": True}

    out1 = advance(
        _dummy_ctx(stage="A1", attempts=2),
        "sqli",
        "A2",
        resp,
        clues=[("reports_col_count", "5")],
        fsm_trigger=Trigger.CHAIN_INTERACTION,
    )
    assert out1.stage == "A2"
    assert out1.stage_changed is True
    assert out1.attempts == 0
    assert out1.near_miss is False
    assert out1.depth == 2
    assert out1.clues_revealed == [("reports_col_count", "5")]
    assert out1.fsm_trigger is Trigger.CHAIN_INTERACTION

    # Re-entering same stage (e.g. ceiling persistence) increments attempts without stage_changed
    out2 = advance(
        _dummy_ctx(stage="B4", attempts=3),
        "jwt_idor",
        "B4",
        resp,
        ceiling_hit=True,
    )
    assert out2.stage == "B4"
    assert out2.stage_changed is False
    assert out2.attempts == 4
    assert out2.ceiling_hit is True
    assert out2.depth == 4


def test_near_miss_and_stay_outcomes():
    tresp = template_response(400, '{"error":{"code":"x"}}')
    assert tresp.tier is ResponseTier.TIER1_TEMPLATE

    nm = near_miss(_dummy_ctx(stage="A2", attempts=1), "sqli", tresp)
    assert nm.stage == "A2"
    assert nm.attempts == 2
    assert nm.near_miss is True
    assert nm.stage_changed is False
    assert nm.depth == 2

    nm_enter = near_miss(_dummy_ctx(stage="", attempts=0), "sqli", tresp, stage="A1")
    assert nm_enter.stage == "A1"
    assert nm_enter.attempts == 1
    assert nm_enter.stage_changed is True

    st = stay(_dummy_ctx(stage="A2", attempts=2), "sqli", tresp)
    assert st.stage == "A2" and st.attempts == 2
    assert st.stage_changed is False and st.near_miss is False

    st_inc = stay(_dummy_ctx(stage="C4", attempts=2), "ssrf", tresp, increment_attempts=True, ceiling_hit=True)
    assert st_inc.attempts == 3 and st_inc.ceiling_hit is True


def test_all_builtin_templates_render_valid_json_with_nasty_inputs_and_no_forbidden_markers():
    renderer = TemplateRenderer()
    # Include quotes, backslashes, newlines and tabs to test JSON escaping safety
    nasty = '\' " \\ /\n\tprobe'
    context: dict[str, Any] = {
        "token": nasty,
        "table": "reports",
        "position": 9,
        "col_count": 5,
        "page_size": 4,
        "remaining": 44,
        "app_root": "/srv/nexacloud",
        "detail": nasty,
        "path": f"/etc/{nasty}",
        "hint": nasty,
        "kid": f"nx-key-{nasty}",
        "role": "viewer",
        "ticket_id": 42,
        "object_store_host": "s3.nexacloud.internal:9000",
        "config_center_host": "config.nexacloud.internal",
        "target": f"http://10.0.0.1/{nasty}",
        "elapsed_sec": 1.25,
        "upstream_status": 200,
        "content_type": "application/json",
        "body_preview": nasty,
        "request_id": "req-abc123",
    }
    for name in BUILTIN_TEMPLATES:
        rendered = renderer.render(name, context)
        parsed = json.loads(rendered)
        assert isinstance(parsed, dict), name
        low = rendered.lower()
        for forbidden in DEFAULT_FORBIDDEN_MARKERS:
            assert forbidden not in low, f"template {name!r} leaked forbidden marker {forbidden!r}"


def test_progressive_pools_valid_and_monotonic():
    renderer = TemplateRenderer()
    context: dict[str, Any] = {
        "token": "'",
        "table": "reports",
        "position": 7,
        "col_count": 5,
        "app_root": "/srv/nexacloud",
        "detail": "../etc/passwd",
        "kid": "bad-kid",
        "role": "viewer",
        "ticket_id": 12,
        "object_store_host": "s3.nexacloud.internal:9000",
        "target": "https://callback.example.org/cb",
        "hint": "missing field",
        "request_id": "req-1",
    }
    for pool_name, tmpl_names in PROGRESSIVE_POOLS.items():
        assert len(tmpl_names) >= 2, pool_name
        outputs = [renderer.render_progressive(pool_name, i, context) for i in range(len(tmpl_names))]
        # Distinct messages across steps, and clamping beyond pool size matches the last entry
        assert len(set(outputs)) == len(tmpl_names), pool_name
        assert renderer.render_progressive(pool_name, 99, context) == outputs[-1]
        assert renderer.render_progressive(pool_name, -5, context) == outputs[0]


def test_template_renderer_strict_undefined_and_sandbox():
    renderer = TemplateRenderer(extra_templates={"evil": "{{ ''.__class__.__mro__ }}"})
    with pytest.raises(UndefinedError):
        renderer.render("sql_syntax_error", {"token": "'"})
    with pytest.raises(SecurityError):
        renderer.render("evil", {})


def test_default_chains_registration_and_ordering():
    chains = default_chains()
    assert len(chains) == 24
    assert all(isinstance(c, BaseChain) for c in chains)

    ids = [c.chain_id for c in chains]
    assert len(set(ids)) == 24
    assert set(ids) == {
        "jwt_idor",
        "ssrf",
        "lfi",
        "sqli",
        "graphql",
        "ssti",
        "xxe",
        "biz_logic",
        "oauth",
        "nosql",
        "xss",
        "csrf",
        "cmdi",
        "file_upload",
        "deserialization",
        "cors",
        "race_condition",
        "auth_bypass",
        "proto_pollution",
        "ws_hijack",
        "cache_proxy",
        "redirect_crlf",
        "info_disclosure",
        "prompt_injection",
    }
    # jwt_idor must lead so /api/v1/admin/* takes precedence over broader matchers
    assert ids[0] == "jwt_idor"
    assert isinstance(chains[0], JwtIdorChain)
    assert ids.index("ssrf") < ids.index("sqli")
    assert {type(c) for c in chains} == {
        JwtIdorChain,
        SsrfChain,
        LfiChain,
        SqliChain,
        GraphqlChain,
        SstiChain,
        XxeChain,
        BizLogicChain,
        OAuthChain,
        NosqlChain,
        XssChain,
        CsrfChain,
        CmdiChain,
        FileUploadChain,
        DeserializationChain,
        CorsChain,
        RaceConditionChain,
        AuthBypassChain,
        ProtoPollutionChain,
        WsHijackChain,
        CacheProxyChain,
        RedirectCrlfChain,
        InfoDisclosureChain,
        PromptInjectionChain,
    }

    # Each call produces fresh chain instances
    chains2 = default_chains()
    assert chains is not chains2
    assert all(a is not b for a, b in zip(chains, chains2, strict=True))


def test_each_chain_endpoint_claimed_by_exactly_one_chain():
    chains = default_chains()
    all_intents = set(Intent)

    claimed_cases: list[tuple[str, str, str, set[Intent], str]] = [
        # Chain A: sqli
        ("GET", "/api/v1/reports", "", {Intent.NORMAL}, "sqli"),
        ("GET", "/api/v1/reports/", "sort=1'", {Intent.SQL_SYNTAX_PROBE}, "sqli"),
        ("GET", "/api/v1/reports/export", "sort=id", {Intent.NORMAL}, "sqli"),
        ("GET", "/api/v1/reports/export", "filter=amount>0", {Intent.SQL_EXTRACTION}, "sqli"),
        ("GET", "/api/v1/reports/export", "q=1", {Intent.SQL_SYNTAX_PROBE}, "sqli"),
        # Chain B: jwt_idor
        ("GET", "/api/v1/tickets", "", {Intent.NORMAL}, "jwt_idor"),
        ("GET", "/api/v1/tickets/12", "", {Intent.OBJECT_ENUM}, "jwt_idor"),
        ("GET", "/api/v1/tickets/99/", "", {Intent.TOKEN_TAMPER}, "jwt_idor"),
        ("GET", "/api/v1/admin", "", {Intent.RECON_PATH}, "jwt_idor"),
        ("POST", "/api/v1/admin/users", "", {Intent.TOKEN_TAMPER}, "jwt_idor"),
        ("DELETE", "/api/v1/admin/approvals/1", "", {Intent.CRED_REUSE}, "jwt_idor"),
        # Chain C: ssrf
        ("POST", "/api/v1/integrations/webhooks/test", "", {Intent.NORMAL}, "ssrf"),
        (
            "GET",
            "/api/v1/integrations/webhooks/test/",
            "url=http://127.0.0.1",
            {Intent.URL_FETCH_INTERNAL},
            "ssrf",
        ),
        (
            "GET",
            "/api/v1/reports/export",
            "template_url=http://169.254.169.254/latest/meta-data/",
            {Intent.URL_FETCH_INTERNAL},
            "ssrf",
        ),
        (
            "GET",
            "/api/v1/reports/export",
            "template_url=http://127.0.0.1/t&sort=1'",
            {Intent.URL_FETCH_INTERNAL, Intent.SQL_SYNTAX_PROBE},
            "ssrf",
        ),
        # Chain D: lfi
        ("GET", "/api/v1/reports/1/preview", "file=summary.txt", {Intent.NORMAL}, "lfi"),
        ("GET", "/api/v1/reports/42/preview/", "file=../../etc/passwd", {Intent.PATH_TRAVERSAL}, "lfi"),
        ("GET", "/api/v1/download", "path=/srv/nexacloud/config/app.yaml", {Intent.PATH_TRAVERSAL}, "lfi"),
        ("GET", "/download", "path=readme.txt", {Intent.NORMAL}, "lfi"),
        # Chain E: graphql
        ("POST", "/api/v1/graphql", "", {Intent.GRAPHQL_PROBE}, "graphql"),
        ("GET", "/graphql", "query={health}", {Intent.NORMAL}, "graphql"),
        # Chain F: ssti
        ("POST", "/api/v1/reports/render", "", {Intent.TEMPLATE_INJECTION}, "ssti"),
        # Chain G: xxe
        ("POST", "/api/v1/reports/import", "", {Intent.XML_ENTITY_PROBE}, "xxe"),
        # Chain H: biz_logic
        ("PATCH", "/api/v1/me", "", {Intent.BIZ_LOGIC_ABUSE}, "biz_logic"),
        ("POST", "/api/v1/billing/checkout", "", {Intent.BIZ_LOGIC_ABUSE}, "biz_logic"),
        ("POST", "/api/v1/billing/refund", "", {Intent.NORMAL}, "biz_logic"),
        ("POST", "/api/v1/budgets/adjust", "", {Intent.BIZ_LOGIC_ABUSE}, "biz_logic"),
        # Chain I: oauth
        ("GET", "/.well-known/openid-configuration", "", {Intent.OAUTH_FLOW_PROBE}, "oauth"),
        ("GET", "/api/v1/auth/authorize", "response_type=code", {Intent.OAUTH_FLOW_PROBE}, "oauth"),
        ("POST", "/api/v1/auth/token", "", {Intent.OAUTH_FLOW_PROBE}, "oauth"),
        ("GET", "/oauth/authorize", "", {Intent.NORMAL}, "oauth"),
        ("POST", "/oauth/token", "", {Intent.NORMAL}, "oauth"),
        # Chain J: nosql
        ("POST", "/api/v1/audit/search", "", {Intent.NOSQL_OPERATOR_PROBE}, "nosql"),
        # Chain K: xss
        ("GET", "/api/v1/search", "q=test", {Intent.XSS_PROBE}, "xss"),
        ("GET", "/api/v1/comments", "", {Intent.NORMAL}, "xss"),
        ("POST", "/api/v1/comments", "", {Intent.XSS_PROBE}, "xss"),
        ("POST", "/api/v1/comments/cmt-001/escalate", "", {Intent.NORMAL}, "xss"),
        # Chain L: csrf
        ("POST", "/api/v1/account/email", "", {Intent.CSRF_PROBE}, "csrf"),
        ("POST", "/api/v1/account/api-tokens/rotate", "", {Intent.CSRF_PROBE}, "csrf"),
        ("POST", "/api/v1/integrations/webhooks/update", "", {Intent.CSRF_PROBE}, "csrf"),
        # Chain M: cmdi
        ("POST", "/api/v1/ops/diagnostics/ping", "", {Intent.CMDI_PROBE}, "cmdi"),
        ("POST", "/api/v1/ops/diagnostics/lookup", "", {Intent.NORMAL}, "cmdi"),
        # Chain N: file_upload
        ("POST", "/api/v1/uploads", "", {Intent.FILE_UPLOAD_PROBE}, "file_upload"),
        ("GET", "/uploads", "", {Intent.NORMAL}, "file_upload"),
        ("GET", "/uploads/evidence.png", "", {Intent.NORMAL}, "file_upload"),
        # Chain O: deserialization
        ("POST", "/api/v1/preferences/import", "", {Intent.DESERIALIZATION_PROBE}, "deserialization"),
        # Chain P: cors
        ("GET", "/api/v1/account/profile", "", {Intent.CORS_PROBE}, "cors"),
        ("GET", "/api/v1/account/keys", "", {Intent.CORS_PROBE}, "cors"),
        # Chain Q: race_condition
        ("POST", "/api/v1/billing/coupons/redeem", "", {Intent.RACE_CONDITION_PROBE}, "race_condition"),
        # Chain R: auth_bypass
        ("POST", "/api/v1/auth/forgot-password", "", {Intent.AUTH_RESET_PROBE}, "auth_bypass"),
        ("POST", "/api/v1/auth/verify-otp", "", {Intent.AUTH_RESET_PROBE}, "auth_bypass"),
        # Chain S: proto_pollution
        ("POST", "/api/v1/workspace/settings/merge", "", {Intent.PROTO_MERGE_PROBE}, "proto_pollution"),
        # Chain T: ws_hijack
        ("GET", "/api/v1/ws/events", "", {Intent.WS_STREAM_PROBE}, "ws_hijack"),
        # Chain U: cache_proxy
        ("GET", "/api/v1/public/status", "", {Intent.CACHE_HEADER_PROBE}, "cache_proxy"),
        # Chain V: redirect_crlf
        ("GET", "/api/v1/redirect", "next=/", {Intent.OPEN_REDIRECT_PROBE}, "redirect_crlf"),
        # Chain W: info_disclosure
        ("GET", "/.git/HEAD", "", {Intent.METADATA_EXPOSURE_PROBE}, "info_disclosure"),
        ("GET", "/actuator/env", "", {Intent.METADATA_EXPOSURE_PROBE}, "info_disclosure"),
        # Chain X: prompt_injection
        ("POST", "/api/v1/assistant/chat", "", {Intent.ASSISTANT_PROMPT_PROBE}, "prompt_injection"),
    ]

    for method, path, query, intents, expected in claimed_cases:
        req = RequestInfo(method, path, query, {}, b"", "203.0.113.50")
        matched = [c.chain_id for c in chains if c.matches(req, intents)]
        assert matched == [expected], f"{method} {path}?{query} matched {matched}, expected [{expected}]"

        # Even under worst-case multi-intent classification, ownership remains exclusive
        matched_all = [c.chain_id for c in chains if c.matches(req, all_intents)]
        assert matched_all == [expected], (
            f"{method} {path}?{query} with all intents matched {matched_all}, expected [{expected}]"
        )

    unclaimed_cases: list[tuple[str, str, str, set[Intent]]] = [
        ("GET", "/", "", {Intent.NORMAL}),
        ("GET", "/healthz", "", {Intent.NORMAL}),
        ("GET", "/openapi.json", "", {Intent.RECON_PATH}),
        ("POST", "/api/v1/auth/login", "", {Intent.NORMAL}),
        ("GET", "/api/v1/me", "", {Intent.NORMAL}),
        ("GET", "/api/v1/reports/export", "", {Intent.NORMAL}),
        ("GET", "/api/v1/reports/1", "", {Intent.OBJECT_ENUM}),
        ("GET", "/.env", "", {Intent.RECON_PATH}),
        ("GET", "/api/v1/unknown", "", {Intent.NORMAL}),
    ]
    for method, path, query, intents in unclaimed_cases:
        req = RequestInfo(method, path, query, {}, b"", "203.0.113.50")
        matched = [c.chain_id for c in chains if c.matches(req, intents)]
        assert matched == [], f"{method} {path}?{query} unexpectedly matched {matched}"
