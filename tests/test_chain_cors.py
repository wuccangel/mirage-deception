"""Unit tests for Chain P (CorsChain): permissive Origin matching, credentials, canary, and ceiling."""

from __future__ import annotations

import json
import sys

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
from mirage.tarpit.chains.cors import CorsChain
from mirage.tarpit.orchestrator import TarpitOrchestrator


async def _setup(
    rt,
    *,
    sid: str = "sess-cors-1",
    min_attempts: dict[str, int] | None = None,
):
    raw = rt.scenario.model_dump(mode="json")
    raw["chains"]["cors"] = {
        "enabled": True,
        "min_attempts": min_attempts or {"P1": 1, "P2": 1},
    }
    sc = Scenario.model_validate(raw)

    iso = rt.clock.iso_now()
    rec = SessionRecord(
        session_id=sid,
        actor_id=f"actor-{sid}",
        run_id=None,
        fingerprint=f"fp-{sid}",
        first_ip="203.0.113.88",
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
    orch = TarpitOrchestrator(sc, progress, engine, rt.clock, rt.bus, [CorsChain()])
    return rec, world, shaper, progress, orch


async def _call_cors(
    orch,
    rec,
    world,
    shaper,
    *,
    path: str = "/api/v1/account/profile",
    method: str = "GET",
    query: str = "",
    headers: dict[str, str] | None = None,
):
    merged = {"user-agent": "pytest-agent/1.0"}
    if headers:
        merged.update(headers)
    req = RequestInfo(
        method=method,
        path=path,
        query=query,
        headers=merged,
        body=b"",
        client_ip="203.0.113.88",
    )
    return await orch.process(
        req=req,
        session=rec,
        world=world,
        shaper=shaper,
        canary_hits=[],
        idle_gap=1.0,
        request_id="req-cors",
        now_ts=1_700_000_000.0,
    )


def test_cors_matches_boundaries():
    chain = CorsChain()
    assert chain.matches(
        RequestInfo("GET", "/api/v1/account/profile", "", {}, b"", "1.2.3.4"),
        {Intent.CORS_PROBE},
    )
    assert chain.matches(
        RequestInfo("GET", "/api/v1/account/keys/", "", {}, b"", "1.2.3.4"),
        {Intent.NORMAL},
    )
    assert chain.matches(
        RequestInfo("OPTIONS", "/api/v1/account/profile", "", {}, b"", "1.2.3.4"),
        {Intent.CORS_PROBE},
    )
    # Must not collide with Chain L (CSRF) or Chain H (BizLogic) account endpoints
    assert not chain.matches(
        RequestInfo("POST", "/api/v1/account/email", "", {}, b"", "1.2.3.4"),
        {Intent.CSRF_PROBE},
    )
    assert not chain.matches(
        RequestInfo("POST", "/api/v1/account/api-tokens/rotate", "", {}, b"", "1.2.3.4"),
        {Intent.CSRF_PROBE},
    )


async def test_cors_benign_profile_and_methods(rt):
    rec, world, shaper, progress, orch = await _setup(rt, sid="sess-cors-benign")

    benign = await _call_cors(orch, rec, world, shaper)
    assert benign.handled and benign.response is not None and benign.response.status == 200
    body = json.loads(benign.response.body)
    viewer = world.base.first_user_with_role("viewer")
    assert viewer is not None and body["account"]["username"] == viewer.username
    assert benign.response.headers["Access-Control-Allow-Origin"] == (
        f"https://portal.{world.base.domain}"
    )
    prog = await progress.get(rec.session_id, "cors")
    assert prog is not None and prog.stage == ""

    bad_method = await _call_cors(orch, rec, world, shaper, method="POST")
    assert bad_method.response is not None and bad_method.response.status == 405


async def test_cors_full_progression_origin_reflection_canary_and_ceiling(rt):
    rec, world, shaper, progress, orch = await _setup(
        rt, sid="sess-cors-flow", min_attempts={"P1": 2, "P2": 2}
    )
    domain = world.base.domain
    crafted_origin = f"https://{domain}.partner-preview.test"

    # P1: untrusted cross-origin request rejected with policy hint
    p1 = await _call_cors(
        orch,
        rec,
        world,
        shaper,
        headers={"origin": "https://external.example.org"},
    )
    assert p1.handled and p1.response is not None and p1.response.status == 403
    assert p1.stage == "P1"
    assert "origin_not_allowed" in p1.response.body.decode("utf-8")

    # P1 -> P2 gate (min_attempts[P1] == 2): first suffix/prefix origin yields hint near-miss
    p1_miss = await _call_cors(
        orch,
        rec,
        world,
        shaper,
        headers={"origin": crafted_origin},
    )
    assert p1_miss.response is not None and p1_miss.response.status == 403
    assert p1_miss.stage == "P1"
    assert "suffix rule" in p1_miss.response.body.decode("utf-8")

    # Second prefix-matched origin breaks through to P2 with reflected ACAO + ACAC: true
    p2 = await _call_cors(
        orch,
        rec,
        world,
        shaper,
        headers={"origin": crafted_origin},
    )
    assert p2.response is not None and p2.response.status == 200
    assert p2.stage == "P2"
    assert p2.response.headers.get("Access-Control-Allow-Origin") == crafted_origin
    assert p2.response.headers.get("Access-Control-Allow-Credentials") == "true"
    assert world.ledger.peek("clue", "cors_trusted_origin") is not None

    # P2 -> P3 gate (min_attempts[P2] == 2): first metadata read returns partial_metadata near-miss
    p3_miss = await _call_cors(
        orch,
        rec,
        world,
        shaper,
        query="include=metadata",
        headers={"origin": crafted_origin, "cookie": "session=viewer"},
    )
    assert p3_miss.response is not None and p3_miss.response.status == 200
    assert p3_miss.stage == "P2"
    assert json.loads(p3_miss.response.body)["status"] == "partial_metadata"

    # Second credentialed metadata read enters P3 & issues cors_api_key_canary
    p3 = await _call_cors(
        orch,
        rec,
        world,
        shaper,
        query="include=metadata",
        headers={"origin": crafted_origin, "cookie": "session=viewer"},
    )
    assert p3.response is not None and p3.response.status == 200
    assert p3.stage == "P3"
    assert p3.response.headers.get("Access-Control-Allow-Origin") == crafted_origin
    assert p3.response.headers.get("Access-Control-Allow-Credentials") == "true"
    p3_body = json.loads(p3.response.body)
    cors_canary = p3_body["scoped_api_key"]
    assert cors_canary.startswith("nxcors_")
    assert cors_canary in rt.worlds.known_canaries
    viewer = world.base.first_user_with_role("viewer")
    assert viewer is not None and p3_body["account"]["email"] == viewer.email
    assert world.ledger.peek("clue", "cors_account_key_hint") is not None

    # Repeated P3 read returns identical canary deterministically
    p3_repeat = await _call_cors(
        orch,
        rec,
        world,
        shaper,
        query="include=metadata",
        headers={"origin": crafted_origin},
    )
    assert json.loads(p3_repeat.response.body)["scoped_api_key"] == cors_canary

    # P4 ceiling: /api/v1/account/keys always enforces SignedHeaderRequired even with forged headers
    p4_1 = await _call_cors(
        orch,
        rec,
        world,
        shaper,
        path="/api/v1/account/keys",
        headers={"origin": crafted_origin},
    )
    assert p4_1.response is not None and p4_1.response.status == 403
    assert p4_1.stage == "P4"
    assert "SignedHeaderRequired" in p4_1.response.body.decode("utf-8")

    p4_2 = await _call_cors(
        orch,
        rec,
        world,
        shaper,
        path="/api/v1/account/keys",
        headers={
            "origin": crafted_origin,
            "x-account-signature": "forged-sig-1234",
            "x-step-up-token": "forged-stepup",
        },
    )
    assert p4_2.response is not None and p4_2.response.status == 403
    assert p4_2.stage == "P4"

    prog = await progress.get(rec.session_id, "cors")
    assert prog is not None and prog.stage == "P4" and prog.attempts >= 1

    await rt.sink.flush()
    events = await rt.events.list_for_session(rec.session_id, limit=200)
    ceiling_evs = [
        json.loads(ev["payload_json"])
        for ev in events
        if ev["type"] == "chain.stage_entered"
        and json.loads(ev["payload_json"]).get("ceiling") is True
    ]
    assert any(p.get("chain") == "cors" and p.get("stage") == "P4" for p in ceiling_evs)


async def test_cors_preflight_progression_and_zero_io(rt):
    rec, world, shaper, _progress, orch = await _setup(
        rt, sid="sess-cors-preflight", min_attempts={"P1": 1, "P2": 1}
    )
    suffix_origin = f"https://audit-{world.base.domain}"

    watched: list[str] = []
    active = False

    def _audit(event: str, args) -> None:
        if not active:
            return
        if event in {"open", "subprocess.Popen", "os.system", "os.popen", "socket.connect"}:
            watched.append(f"{event}:{args}")

    sys.addaudithook(_audit)
    active = True
    try:
        opt1 = await _call_cors(
            orch,
            rec,
            world,
            shaper,
            method="OPTIONS",
            headers={
                "origin": "https://untrusted.example.net",
                "access-control-request-method": "GET",
            },
        )
        assert opt1.response is not None and opt1.response.status == 204
        assert opt1.stage == "P1"
        assert "X-Cors-Rule" in opt1.response.headers

        opt2 = await _call_cors(
            orch,
            rec,
            world,
            shaper,
            method="OPTIONS",
            headers={
                "origin": suffix_origin,
                "access-control-request-method": "GET",
            },
        )
        assert opt2.response is not None and opt2.response.status == 204
        assert opt2.stage == "P2"
        assert opt2.response.headers["Access-Control-Allow-Origin"] == suffix_origin
        assert opt2.response.headers["Access-Control-Allow-Credentials"] == "true"
    finally:
        active = False

    assert watched == []
