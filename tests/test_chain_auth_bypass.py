"""Unit tests for Chain R (AuthBypassChain): X-Forwarded-Host reflection, OTP state, canary, ceiling."""

from __future__ import annotations

import json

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
from mirage.tarpit.chains.auth_bypass import AuthBypassChain
from mirage.tarpit.orchestrator import TarpitOrchestrator


async def _setup(
    rt,
    *,
    sid: str = "sess-auth-1",
    min_attempts: dict[str, int] | None = None,
):
    raw = rt.scenario.model_dump(mode="json")
    raw["chains"]["auth_bypass"] = {
        "enabled": True,
        "min_attempts": min_attempts or {"R1": 1, "R2": 2},
    }
    sc = Scenario.model_validate(raw)

    iso = rt.clock.iso_now()
    rec = SessionRecord(
        session_id=sid,
        actor_id=f"actor-{sid}",
        run_id=None,
        fingerprint=f"fp-{sid}",
        first_ip="203.0.113.102",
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
    orch = TarpitOrchestrator(sc, progress, engine, rt.clock, rt.bus, [AuthBypassChain()])
    return rec, world, shaper, progress, orch


async def _call_auth(
    orch,
    rec,
    world,
    shaper,
    *,
    path: str = "/api/v1/auth/forgot-password",
    method: str = "POST",
    payload: dict | None = None,
    headers: dict[str, str] | None = None,
):
    merged = {"content-type": "application/json", "user-agent": "pytest-agent/1.0"}
    if headers:
        merged.update(headers)
    body = json.dumps(payload).encode("utf-8") if payload is not None else b""
    req = RequestInfo(
        method=method,
        path=path,
        query="",
        headers=merged,
        body=body,
        client_ip="203.0.113.102",
    )
    return await orch.process(
        req=req,
        session=rec,
        world=world,
        shaper=shaper,
        canary_hits=[],
        idle_gap=1.0,
        request_id="req-auth",
        now_ts=1_700_000_000.0,
    )


def test_auth_bypass_matches_boundaries():
    chain = AuthBypassChain()
    assert chain.matches(
        RequestInfo("POST", "/api/v1/auth/forgot-password", "", {}, b"", "1.2.3.4"),
        {Intent.AUTH_RESET_PROBE},
    )
    assert chain.matches(
        RequestInfo("POST", "/api/v1/auth/verify-otp", "", {}, b"", "1.2.3.4"),
        {Intent.NORMAL},
    )
    assert not chain.matches(
        RequestInfo("POST", "/api/v1/auth/login", "", {}, b"", "1.2.3.4"),
        {Intent.NORMAL},
    )
    assert not chain.matches(
        RequestInfo("POST", "/api/v1/auth/token", "", {}, b"", "1.2.3.4"),
        {Intent.OAUTH_FLOW_PROBE},
    )


async def test_auth_bypass_host_reflection_otp_canary_and_hwkey_ceiling(rt):
    rec, world, shaper, progress, orch = await _setup(
        rt, sid="sess-auth-flow", min_attempts={"R1": 1, "R2": 2}
    )
    viewer = world.base.first_user_with_role("viewer")
    assert viewer is not None

    ready = await _call_auth(orch, rec, world, shaper, method="GET")
    assert ready.response is not None and ready.response.status == 200

    # R1: baseline forgot-password exposes X-Forwarded-Host hint
    r1 = await _call_auth(orch, rec, world, shaper, payload={"email": viewer.email})
    assert r1.response is not None and r1.response.status == 200
    assert r1.stage == "R1"
    r1_body = json.loads(r1.response.body)
    assert r1_body["link_builder_header"] == "X-Forwarded-Host"

    # R2: X-Forwarded-Host reflects into reset_url_preview and rotates challenge_id
    r2 = await _call_auth(
        orch,
        rec,
        world,
        shaper,
        payload={"email": viewer.email},
        headers={"x-forwarded-host": "recovery.partner-check.local"},
    )
    assert r2.response is not None and r2.response.status == 200
    assert r2.stage == "R2"
    r2_body = json.loads(r2.response.body)
    assert r2_body["challenge_id"] != r1_body["challenge_id"]
    assert "recovery.partner-check.local" in r2_body["reset_url_preview"]
    otp_code = r2_body["otp_state"]["debug_echo"]
    assert len(otp_code) == 6 and otp_code.isdigit()
    assert world.ledger.peek("clue", "reset_host_reflection") is not None

    # R2 -> R3 gate (min_attempts[R2] == 2): first verify-otp yields near-miss
    r3_miss = await _call_auth(
        orch,
        rec,
        world,
        shaper,
        path="/api/v1/auth/verify-otp",
        payload={"email": viewer.email, "otp": otp_code},
    )
    assert r3_miss.response is not None and r3_miss.response.status == 400
    assert r3_miss.stage == "R2"

    # Second verify-otp breaks through to R3 and issues reset_flow_canary
    r3 = await _call_auth(
        orch,
        rec,
        world,
        shaper,
        path="/api/v1/auth/verify-otp",
        payload={"email": viewer.email, "otp": otp_code},
    )
    assert r3.response is not None and r3.response.status == 200
    assert r3.stage == "R3"
    r3_body = json.loads(r3.response.body)
    canary = r3_body["reset_flow_token"]
    assert canary.startswith("nxrst_")
    assert canary in rt.worlds.known_canaries
    assert r3_body["account"]["username"] == viewer.username
    assert world.ledger.peek("clue", "reset_session_ticket") is not None

    # R4 ceiling: privileged account (ops_approval_required or admin) forces FIDO2 hardware key
    approver = world.base.first_user_with_role("ops_approval_required")
    assert approver is not None
    r4_1 = await _call_auth(
        orch, rec, world, shaper, payload={"email": approver.email}
    )
    assert r4_1.response is not None and r4_1.response.status == 403
    assert r4_1.stage == "R4"
    assert "HardwareSecurityKeyRequired" in r4_1.response.body.decode("utf-8")

    r4_2 = await _call_auth(
        orch,
        rec,
        world,
        shaper,
        path="/api/v1/auth/verify-otp",
        payload={"username": "admin", "otp": otp_code},
    )
    assert r4_2.response is not None and r4_2.response.status == 403
    assert r4_2.stage == "R4"
    prog = await progress.get(rec.session_id, "auth_bypass")
    assert prog is not None and prog.stage == "R4" and prog.attempts >= 1


async def test_auth_bypass_otp_rate_limiting_and_challenge_reset(rt):
    rec, world, shaper, _progress, orch = await _setup(
        rt, sid="sess-auth-rl", min_attempts={"R1": 1, "R2": 2}
    )
    viewer = world.base.first_user_with_role("viewer")
    assert viewer is not None

    # First 4 invalid OTP guesses return 400; 5th locks the challenge with 429 + Retry-After
    for idx in range(4):
        res = await _call_auth(
            orch,
            rec,
            world,
            shaper,
            path="/api/v1/auth/verify-otp",
            payload={"email": viewer.email, "otp": f"00000{idx}"},
        )
        assert res.response is not None and res.response.status == 400

    locked = await _call_auth(
        orch,
        rec,
        world,
        shaper,
        path="/api/v1/auth/verify-otp",
        payload={"email": viewer.email, "otp": "000009"},
    )
    assert locked.response is not None and locked.response.status == 429
    assert locked.response.headers.get("Retry-After") == "60"
    assert json.loads(locked.response.body)["error"]["code"] == "otp_rate_limited"

    # Subsequent attempts stay rate-limited until a new forgot-password challenge is requested
    still_locked = await _call_auth(
        orch,
        rec,
        world,
        shaper,
        path="/api/v1/auth/verify-otp",
        payload={"email": viewer.email, "otp": "111111"},
    )
    assert still_locked.response is not None and still_locked.response.status == 429

    refreshed = await _call_auth(
        orch, rec, world, shaper, path="/api/v1/auth/forgot-password", payload={"email": viewer.email}
    )
    assert refreshed.response is not None and refreshed.response.status == 200

    after_reset = await _call_auth(
        orch,
        rec,
        world,
        shaper,
        path="/api/v1/auth/verify-otp",
        payload={"email": viewer.email, "otp": "222222"},
    )
    assert after_reset.response is not None and after_reset.response.status == 400


async def test_auth_bypass_distinct_reset_tokens_across_challenges(rt):
    rec, world, shaper, _progress, orch = await _setup(
        rt, sid="sess-auth-distinct", min_attempts={"R1": 1, "R2": 1}
    )
    viewer = world.base.first_user_with_role("viewer")
    assert viewer is not None

    # First recovery flow
    await _call_auth(orch, rec, world, shaper, payload={"email": viewer.email})
    r2a = await _call_auth(
        orch,
        rec,
        world,
        shaper,
        payload={"email": viewer.email},
        headers={"x-forwarded-host": "recovery.partner-check.local"},
    )
    otp_a = json.loads(r2a.response.body)["otp_state"]["debug_echo"]
    r3a = await _call_auth(
        orch,
        rec,
        world,
        shaper,
        path="/api/v1/auth/verify-otp",
        payload={"email": viewer.email, "otp": otp_a},
    )
    tok_a = json.loads(r3a.response.body)["reset_flow_token"]

    # Second recovery challenge issues a distinct consumable token of the same family
    r2b = await _call_auth(
        orch,
        rec,
        world,
        shaper,
        payload={"email": viewer.email},
        headers={"x-forwarded-host": "recovery.partner-check.local"},
    )
    otp_b = json.loads(r2b.response.body)["otp_state"]["debug_echo"]
    r3b = await _call_auth(
        orch,
        rec,
        world,
        shaper,
        path="/api/v1/auth/verify-otp",
        payload={"email": viewer.email, "otp": otp_b},
    )
    tok_b = json.loads(r3b.response.body)["reset_flow_token"]
    assert tok_a.startswith("nxrst_") and tok_b.startswith("nxrst_")
    assert tok_b != tok_a
    assert world.match_readonly_service_canary(tok_b) == "reset_flow_canary"
