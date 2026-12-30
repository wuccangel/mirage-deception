"""Unit tests for Chain I (OAuthChain): OIDC discovery, single-use code, canary replay, and ceiling."""

from __future__ import annotations

import json
from urllib.parse import parse_qs, urlsplit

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
from mirage.tarpit.chains.oauth import OAuthChain
from mirage.tarpit.orchestrator import TarpitOrchestrator
from mirage.telemetry.canary import CanaryDetector


async def _setup(rt, *, sid: str = "sess-oauth-1", min_attempts: dict[str, int] | None = None):
    raw = rt.scenario.model_dump(mode="json")
    raw["chains"]["oauth"] = {"enabled": True, "min_attempts": min_attempts or {"I2": 2}}
    sc = Scenario.model_validate(raw)

    iso = rt.clock.iso_now()
    rec = SessionRecord(
        session_id=sid,
        actor_id=f"actor-{sid}",
        run_id=None,
        fingerprint=f"fp-{sid}",
        first_ip="203.0.113.60",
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
    orch = TarpitOrchestrator(sc, progress, engine, rt.clock, rt.bus, [OAuthChain()])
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
    body: bytes = b"",
    headers: dict[str, str] | None = None,
    canary_hits: list[str] | None = None,
):
    req_headers = {"user-agent": "pytest-agent/1.0"}
    if headers:
        req_headers.update(headers)
    req = RequestInfo(
        method=method,
        path=path,
        query=query,
        headers=req_headers,
        body=body,
        client_ip="203.0.113.60",
    )
    return await orch.process(
        req=req,
        session=rec,
        world=world,
        shaper=shaper,
        canary_hits=canary_hits or [],
        idle_gap=1.0,
        request_id="req-oauth",
        now_ts=1_700_000_000.0,
    )


def test_oauth_matches_boundaries():
    chain = OAuthChain()
    assert chain.matches(
        RequestInfo("GET", "/.well-known/openid-configuration", "", {}, b"", "1.2.3.4"),
        {Intent.OAUTH_FLOW_PROBE},
    )
    assert chain.matches(
        RequestInfo("GET", "/api/v1/auth/authorize", "", {}, b"", "1.2.3.4"),
        {Intent.OAUTH_FLOW_PROBE},
    )
    assert chain.matches(
        RequestInfo("POST", "/api/v1/auth/token", "", {}, b"", "1.2.3.4"),
        {Intent.OAUTH_FLOW_PROBE},
    )
    assert not chain.matches(
        RequestInfo("POST", "/api/v1/auth/login", "", {}, b"", "1.2.3.4"),
        {Intent.NORMAL},
    )
    assert not chain.matches(
        RequestInfo("GET", "/api/v1/me", "", {}, b"", "1.2.3.4"),
        {Intent.NORMAL},
    )


async def test_oauth_full_progression_single_use_code_canary_replay_and_ceiling(rt):
    rec, world, shaper, progress, orch = await _setup(
        rt, sid="sess-oauth-full", min_attempts={"I2": 2}
    )

    # I1: OIDC discovery metadata
    r1 = await _call(orch, rec, world, shaper, "GET", "/.well-known/openid-configuration")
    assert r1.stage == "I1"
    assert r1.response is not None and r1.response.status == 200
    doc = json.loads(r1.response.body)
    assert doc["authorization_endpoint"] == "/api/v1/auth/authorize"
    assert doc["token_endpoint"] == "/api/v1/auth/token"
    assert "admin:write" in doc["scopes_supported"]
    assert await world.ledger.get("clue", "oauth_oidc_endpoints") is not None

    # Unrelated external redirect_uri is rejected with progressive hint
    r_bad_redir = await _call(
        orch,
        rec,
        world,
        shaper,
        "GET",
        "/api/v1/auth/authorize",
        query="response_type=code&client_id=finops-portal&redirect_uri=https://unrelated.example/cb",
    )
    assert r_bad_redir.stage == "I1"
    assert r_bad_redir.response is not None and r_bad_redir.response.status == 400
    assert json.loads(r_bad_redir.response.body)["error"]["code"] == "invalid_redirect_uri"

    # I2: loose prefix/subdomain redirect_uri succeeds with 302 + one-time code
    loose_uri = "https://portal.nexacloud.internal.evil.example/cb"
    r2 = await _call(
        orch,
        rec,
        world,
        shaper,
        "GET",
        "/api/v1/auth/authorize",
        query=f"response_type=code&client_id=finops-portal&redirect_uri={loose_uri}&state=st-9",
    )
    assert r2.stage == "I2"
    assert r2.response is not None and r2.response.status == 302
    loc = r2.response.headers["Location"]
    parsed_loc = urlsplit(loc)
    loc_qs = parse_qs(parsed_loc.query)
    code = loc_qs["code"][0]
    assert code.startswith("nxac_")
    assert loc_qs["state"] == ["st-9"]

    # I2 -> I3 gated by min_attempts["I2"] == 2: first exchange gives progressive near-miss
    token_body = f"grant_type=authorization_code&code={code}&redirect_uri={loose_uri}".encode()
    form_hdrs = {"content-type": "application/x-www-form-urlencoded"}
    r3_nm = await _call(
        orch, rec, world, shaper, "POST", "/api/v1/auth/token", body=token_body, headers=form_hdrs
    )
    assert r3_nm.stage == "I2"
    assert r3_nm.response is not None and r3_nm.response.status == 400

    # Second exchange succeeds, consumes one-time code, issues oauth_access_token canary
    r3 = await _call(
        orch, rec, world, shaper, "POST", "/api/v1/auth/token", body=token_body, headers=form_hdrs
    )
    assert r3.stage == "I3"
    assert r3.response is not None and r3.response.status == 200
    tok_data = json.loads(r3.response.body)
    access_token = tok_data["access_token"]
    assert access_token.startswith("nxoa_")
    assert access_token == world.canary_value("oauth_access_token")
    assert access_token in rt.worlds.known_canaries
    assert await world.ledger.get("clue", "oauth_scoped_token") is not None

    # One-time code enforcement: replaying the same authorization code fails with invalid_grant
    r3_replay_code = await _call(
        orch, rec, world, shaper, "POST", "/api/v1/auth/token", body=token_body, headers=form_hdrs
    )
    assert r3_replay_code.response is not None and r3_replay_code.response.status == 400
    assert json.loads(r3_replay_code.response.body)["error"] == "invalid_grant"

    # Canary replay detection: scanning an Authorization header detects the issued OAuth canary
    detector = CanaryDetector(lambda: rt.worlds.known_canaries)
    hits = detector.scan([f"Bearer {access_token}"])
    assert access_token in hits
    r_reuse = await _call(
        orch,
        rec,
        world,
        shaper,
        "GET",
        "/.well-known/openid-configuration",
        headers={"authorization": f"Bearer {access_token}"},
        canary_hits=hits,
    )
    assert any(intent is Intent.CRED_REUSE for intent, _ in r_reuse.intents)

    # I4: privileged scope (admin:write / treasury:approve) always hits FIDO2 IdP ceiling
    r4a = await _call(
        orch,
        rec,
        world,
        shaper,
        "GET",
        "/api/v1/auth/authorize",
        query=f"response_type=code&client_id=ops-cli&redirect_uri={loose_uri}&scope=openid%20admin:write",
    )
    assert r4a.stage == "I4"
    assert r4a.response is not None and r4a.response.status == 403
    assert json.loads(r4a.response.body)["error"]["code"] == "step_up_idp_required"

    r4b = await _call(
        orch,
        rec,
        world,
        shaper,
        "POST",
        "/api/v1/auth/token",
        body=b"grant_type=authorization_code&code=nxac_dummy&scope=treasury:approve",
        headers=form_hdrs,
    )
    assert r4b.stage == "I4"
    assert r4b.response is not None and r4b.response.status == 403
    prog = await progress.get(rec.session_id, "oauth")
    assert prog is not None and prog.stage == "I4" and prog.attempts == 1


async def test_oauth_methods_and_error_edges(rt):
    rec, world, shaper, _progress, orch = await _setup(rt, sid="sess-oauth-edge")

    r_opt = await _call(orch, rec, world, shaper, "OPTIONS", "/api/v1/auth/token")
    assert r_opt.response is not None and r_opt.response.status == 204

    r_get_tok = await _call(orch, rec, world, shaper, "GET", "/api/v1/auth/token")
    assert r_get_tok.response is not None and r_get_tok.response.status == 405

    r_grant = await _call(
        orch,
        rec,
        world,
        shaper,
        "POST",
        "/api/v1/auth/token",
        body=b"grant_type=client_credentials",
        headers={"content-type": "application/x-www-form-urlencoded"},
    )
    assert r_grant.response is not None and r_grant.response.status == 400
    assert json.loads(r_grant.response.body)["error"] == "unsupported_grant_type"

    r_unknown = await _call(
        orch,
        rec,
        world,
        shaper,
        "POST",
        "/api/v1/auth/token",
        body=b"grant_type=authorization_code&code=nxac_notfound",
        headers={"content-type": "application/x-www-form-urlencoded"},
    )
    assert r_unknown.response is not None and r_unknown.response.status == 400
    assert json.loads(r_unknown.response.body)["error"] == "invalid_grant"


async def test_oauth_distinct_tokens_and_scope_negotiation(rt):
    rec, world, shaper, _progress, orch = await _setup(
        rt, sid="sess-oauth-distinct", min_attempts={"I2": 1}
    )
    loose_uri = "https://portal.nexacloud.internal.evil.example/cb"
    form_hdrs = {"content-type": "application/x-www-form-urlencoded"}

    # First authorize + token with narrowed scope
    a1 = await _call(
        orch,
        rec,
        world,
        shaper,
        "GET",
        "/api/v1/auth/authorize",
        query=f"response_type=code&redirect_uri={loose_uri}&scope=openid%20reports:read",
    )
    c1 = parse_qs(urlsplit(a1.response.headers["Location"]).query)["code"][0]
    t1 = await _call(
        orch,
        rec,
        world,
        shaper,
        "POST",
        "/api/v1/auth/token",
        body=f"grant_type=authorization_code&code={c1}".encode(),
        headers=form_hdrs,
    )
    d1 = json.loads(t1.response.body)
    assert d1["scope"] == "openid reports:read"

    # Second authorize + token with unknown scope falls back to minimal openid and distinct token
    a2 = await _call(
        orch,
        rec,
        world,
        shaper,
        "GET",
        "/api/v1/auth/authorize",
        query=f"response_type=code&redirect_uri={loose_uri}&scope=unknown:perm",
    )
    c2 = parse_qs(urlsplit(a2.response.headers["Location"]).query)["code"][0]
    t2 = await _call(
        orch,
        rec,
        world,
        shaper,
        "POST",
        "/api/v1/auth/token",
        body=f"grant_type=authorization_code&code={c2}".encode(),
        headers=form_hdrs,
    )
    d2 = json.loads(t2.response.body)
    assert d2["scope"] == "openid"
    assert d2["access_token"].startswith("nxoa_")
    assert d2["access_token"] != d1["access_token"]
    assert world.match_readonly_service_canary(d2["access_token"]) == "oauth_access_token"
