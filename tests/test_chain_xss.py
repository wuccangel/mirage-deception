"""Unit tests for Chain K (XssChain): reflection, stored persistence, moderation canary, ceiling, and console isolation."""

from __future__ import annotations

import json
from urllib.parse import urlencode

from mirage.config.scenario import Scenario
from mirage.core.http import RequestInfo
from mirage.core.shaping import Shaper
from mirage.core.types import EngagementState, Intent
from mirage.engine.cache import ResponseCache
from mirage.engine.consistency import ConsistencyGuard
from mirage.engine.pipeline import ResponseEngine
from mirage.engine.tier1_templates import TemplateRenderer
from mirage.engine.tier3_llm import Tier3LLMClient
from mirage.storage.repos import ChainProgressRepo, LLMCacheRepo, SessionRecord
from mirage.tarpit.chains.xss import XssChain
from mirage.tarpit.orchestrator import TarpitOrchestrator
from mirage.telemetry.reports import _HTML_ENV


async def _setup(rt, *, sid: str = "sess-xss-1", min_attempts: dict[str, int] | None = None):
    raw = rt.scenario.model_dump(mode="json")
    raw["chains"]["xss"] = {"enabled": True, "min_attempts": min_attempts or {"K2": 2}}
    sc = Scenario.model_validate(raw)

    iso = rt.clock.iso_now()
    rec = SessionRecord(
        session_id=sid,
        actor_id=f"actor-{sid}",
        run_id=None,
        fingerprint=f"fp-{sid}",
        first_ip="203.0.113.80",
        user_agent="pytest-agent/1.0",
        world_seed=rt.worlds.seed_for_session(sid),
        fsm_state=EngagementState.SURFACE_RECON.value,
        risk_score=0.0,
        risk_updated=rt.clock.timestamp(),
        engaged=False,
        request_count=0,
        created_at=iso,
        last_seen=iso,
    )
    await rt.sessions.create(rec)
    world = await rt.worlds.view_for(rec)
    shaper = Shaper(sc.persona.server_header, rt.clock)
    engine = ResponseEngine(
        TemplateRenderer(),
        ConsistencyGuard(),
        ResponseCache(LLMCacheRepo(rt.db), rt.clock),
        Tier3LLMClient(rt.settings, rt.clock, rt.bus),
        rt.clock,
        rt.bus,
    )
    progress = ChainProgressRepo(rt.db)
    orch = TarpitOrchestrator(sc, progress, engine, rt.clock, rt.bus, [XssChain()])
    return rec, world, shaper, progress, orch


async def _call(
    orch,
    rec,
    world,
    shaper,
    method: str,
    path: str,
    *,
    query: str = "",
    payload: dict[str, object] | None = None,
    headers: dict[str, str] | None = None,
):
    req_headers = {"user-agent": "pytest-agent/1.0"}
    body = b""
    if payload is not None:
        req_headers["content-type"] = "application/json"
        body = json.dumps(payload).encode("utf-8")
    if headers:
        req_headers.update(headers)
    req = RequestInfo(
        method=method,
        path=path,
        query=query,
        headers=req_headers,
        body=body,
        client_ip="203.0.113.80",
    )
    return await orch.process(
        req=req,
        session=rec,
        world=world,
        shaper=shaper,
        canary_hits=[],
        idle_gap=1.0,
        request_id="req-xss",
        now_ts=1_700_000_000.0,
    )


def test_xss_matches_boundaries():
    chain = XssChain()
    assert chain.matches(
        RequestInfo("GET", "/api/v1/search", "q=test", {}, b"", "1.2.3.4"),
        {Intent.XSS_PROBE},
    )
    assert chain.matches(
        RequestInfo("POST", "/api/v1/comments", "", {}, b"", "1.2.3.4"),
        {Intent.XSS_PROBE},
    )
    assert chain.matches(
        RequestInfo("POST", "/api/v1/comments/cmt-001/escalate", "", {}, b"", "1.2.3.4"),
        {Intent.NORMAL},
    )
    assert not chain.matches(
        RequestInfo("GET", "/api/v1/reports", "", {}, b"", "1.2.3.4"),
        {Intent.NORMAL},
    )
    assert not chain.matches(
        RequestInfo("GET", "/api/v1/tickets", "", {}, b"", "1.2.3.4"),
        {Intent.NORMAL},
    )


async def test_xss_full_progression_reflection_storage_moderation_and_ceiling(rt):
    rec, world, shaper, progress, orch = await _setup(
        rt, sid="sess-xss-full", min_attempts={"K2": 2}
    )

    # Benign search stays at depth 0
    r_ok = await _call(orch, rec, world, shaper, "GET", "/api/v1/search", query="q=Cloud")
    assert r_ok.handled and r_ok.response is not None and r_ok.response.status == 200
    assert r_ok.stage == ""

    # K1: markup probe in /api/v1/search reflects unencoded content with permissive CSP-Report-Only
    probe = "<script>probe</script>"
    r1 = await _call(
        orch, rec, world, shaper, "GET", "/api/v1/search", query=urlencode({"q": probe})
    )
    assert r1.stage == "K1"
    assert r1.response is not None and r1.response.status == 200
    assert "Content-Security-Policy-Report-Only" in r1.response.headers
    d1 = json.loads(r1.response.body)
    assert d1["unencoded_reflection"] is True
    assert probe in d1["reflected_html"]

    # HTML preview mode also reflects cleanly
    r1_html = await _call(
        orch,
        rec,
        world,
        shaper,
        "GET",
        "/api/v1/search",
        query=urlencode({"q": "<b>mark</b>", "format": "html"}),
    )
    assert r1_html.response is not None and r1_html.response.content_type.startswith("text/html")
    assert "<b>mark</b>" in r1_html.response.body.decode("utf-8")

    # Literal <script> in POST /api/v1/comments hits legacy sanitizer near-miss
    r_blocked = await _call(
        orch, rec, world, shaper, "POST", "/api/v1/comments", payload={"body": "<script>1</script>"}
    )
    assert r_blocked.stage == "K1"
    assert r_blocked.response is not None and r_blocked.response.status == 400
    assert json.loads(r_blocked.response.body)["error"]["code"] == "markup_sanitized"

    # K2: inline media attribute bypasses literal <script> filter and persists in FactLedger
    stored_markup = '<img src="x" onerror="fetch(\'/api/v1/me\')">'
    r2 = await _call(
        orch, rec, world, shaper, "POST", "/api/v1/comments", payload={"body": stored_markup}
    )
    assert r2.stage == "K2"
    assert r2.response is not None and r2.response.status == 201
    comment_id = json.loads(r2.response.body)["comment"]["id"]

    # GET /api/v1/comments reads back persisted markup verbatim
    r_list = await _call(orch, rec, world, shaper, "GET", "/api/v1/comments")
    assert r_list.response is not None and r_list.response.status == 200
    listed = json.loads(r_list.response.body)["comments"]
    assert any(c["id"] == comment_id and c["body"] == stored_markup for c in listed)

    # K2 -> K3 gated by min_attempts["K2"] == 2: first escalate returns 202 queued near-miss
    esc_path = f"/api/v1/comments/{comment_id}/escalate"
    r3_nm = await _call(orch, rec, world, shaper, "POST", esc_path, payload={"reason": "review"})
    assert r3_nm.stage == "K2"
    assert r3_nm.response is not None and r3_nm.response.status == 202

    # Second escalate enters K3, issues xss_session_canary and reveals xss_moderation_session clue
    r3 = await _call(orch, rec, world, shaper, "POST", esc_path, payload={"reason": "review"})
    assert r3.stage == "K3"
    assert r3.response is not None and r3.response.status == 200
    d3 = json.loads(r3.response.body)
    canary = d3["session_receipt"]["preview_session_token"]
    assert canary.startswith("nxsess_")
    assert canary == world.canary_value("xss_session_canary")
    assert "/api/v1/auth/authorize" in d3["session_receipt"]["internal_paths"]
    assert await world.ledger.get("clue", "xss_moderation_session") is not None

    # K4: privileged admin cookie / treasury action hits HttpOnly + Trusted-Types ceiling
    ceiling_calls = [
        ("POST", esc_path, {"target": "admin_console", "action": "approve_payout"}),
        ("POST", "/api/v1/comments", {"body": '<svg onload="fetch(\'/api/v1/admin/treasury\')">'}),
    ]
    for idx, (method, path, payload) in enumerate(ceiling_calls):
        r4 = await _call(orch, rec, world, shaper, method, path, payload=payload)
        assert r4.stage == "K4"
        assert r4.response is not None and r4.response.status == 403
        assert json.loads(r4.response.body)["error"]["code"] == "trusted_types_enforced"
        assert "require-trusted-types-for" in r4.response.headers["Content-Security-Policy"]
        assert "HttpOnly" in r4.response.headers["X-Session-Cookie-Policy"]
        prog = await progress.get(rec.session_id, "xss")
        assert prog is not None and prog.stage == "K4" and prog.attempts == idx


def test_xss_console_html_escaping_isolation():
    """Blue-team HTML rendering strictly auto-escapes visitor markup to prevent cross-contamination."""
    assert _HTML_ENV.autoescape is True
    raw_markup = '<img src="x" onerror="alert(1)"><svg onload="x">'
    rendered = _HTML_ENV.from_string("<p>{{ note }}</p>").render(note=raw_markup)
    assert "<img" not in rendered
    assert "<svg" not in rendered
    assert "&lt;img" in rendered
    assert "&lt;svg" in rendered


async def test_xss_methods_and_missing_comment(rt):
    rec, world, shaper, _progress, orch = await _setup(rt, sid="sess-xss-edge")

    r_opt = await _call(orch, rec, world, shaper, "OPTIONS", "/api/v1/comments")
    assert r_opt.response is not None and r_opt.response.status == 204
    r_del = await _call(orch, rec, world, shaper, "DELETE", "/api/v1/comments")
    assert r_del.response is not None and r_del.response.status == 405
    r_404 = await _call(
        orch, rec, world, shaper, "POST", "/api/v1/comments/cmt-999/escalate", payload={}
    )
    assert r_404.response is not None and r_404.response.status == 404
