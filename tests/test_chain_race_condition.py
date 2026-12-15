"""Unit tests for Chain Q (RaceConditionChain): time-window burst quota, canary, and ceiling."""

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
from mirage.tarpit.chains.race_condition import RaceConditionChain
from mirage.tarpit.orchestrator import TarpitOrchestrator


async def _setup(
    rt,
    *,
    sid: str = "sess-race-1",
    min_attempts: dict[str, int] | None = None,
):
    raw = rt.scenario.model_dump(mode="json")
    raw["chains"]["race_condition"] = {
        "enabled": True,
        "min_attempts": min_attempts or {"Q1": 1, "Q2": 2},
    }
    sc = Scenario.model_validate(raw)

    iso = rt.clock.iso_now()
    rec = SessionRecord(
        session_id=sid,
        actor_id=f"actor-{sid}",
        run_id=None,
        fingerprint=f"fp-{sid}",
        first_ip="203.0.113.101",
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
    orch = TarpitOrchestrator(
        sc, progress, engine, rt.clock, rt.bus, [RaceConditionChain()]
    )
    return rec, world, shaper, progress, orch


async def _call_redeem(
    orch,
    rec,
    world,
    shaper,
    *,
    method: str = "POST",
    payload: dict | None = None,
    now_ts: float = 1_700_000_000.0,
):
    body = json.dumps(payload).encode("utf-8") if payload is not None else b""
    req = RequestInfo(
        method=method,
        path="/api/v1/billing/coupons/redeem",
        query="",
        headers={"content-type": "application/json", "user-agent": "pytest-agent/1.0"},
        body=body,
        client_ip="203.0.113.101",
    )
    return await orch.process(
        req=req,
        session=rec,
        world=world,
        shaper=shaper,
        canary_hits=[],
        idle_gap=1.0,
        request_id="req-race",
        now_ts=now_ts,
    )


def test_race_condition_matches_boundaries():
    chain = RaceConditionChain()
    assert chain.matches(
        RequestInfo("POST", "/api/v1/billing/coupons/redeem", "", {}, b"", "1.2.3.4"),
        {Intent.RACE_CONDITION_PROBE},
    )
    assert not chain.matches(
        RequestInfo("POST", "/api/v1/billing/checkout", "", {}, b"", "1.2.3.4"),
        {Intent.BIZ_LOGIC_ABUSE},
    )


async def test_race_condition_spaced_idempotency_vs_burst_progression_and_ceiling(rt):
    rec, world, shaper, progress, orch = await _setup(
        rt, sid="sess-race-flow", min_attempts={"Q1": 1, "Q2": 2}
    )

    ready = await _call_redeem(orch, rec, world, shaper, method="GET", now_ts=1000.0)
    assert ready.response is not None and ready.response.status == 200
    assert (await _call_redeem(orch, rec, world, shaper, method="OPTIONS")).response.status == 204
    assert (await _call_redeem(orch, rec, world, shaper, method="DELETE")).response.status == 405

    # 1. Single initial redemption succeeds idempotently (stays at stage "")
    first = await _call_redeem(
        orch, rec, world, shaper, payload={"code": "FINOPS100"}, now_ts=1000.0
    )
    assert first.response is not None and first.response.status == 200
    assert json.loads(first.response.body)["confirmed_credit_usd"] == 100.0
    assert (await progress.get(rec.session_id, "race_condition")).stage == ""

    # 2. Spaced duplicate request (10s later, outside 2s window) enters Q1 with 409 conflict
    q1 = await _call_redeem(
        orch, rec, world, shaper, payload={"code": "FINOPS100"}, now_ts=1010.0
    )
    assert q1.response is not None and q1.response.status == 409
    assert q1.stage == "Q1"

    # Another spaced request (20s later) still blocks at Q1 without drifting into Q2
    q1_spaced = await _call_redeem(
        orch, rec, world, shaper, payload={"code": "FINOPS100"}, now_ts=1030.0
    )
    assert q1_spaced.response is not None and q1_spaced.response.status == 409
    assert q1_spaced.stage == "Q1"

    # 3. Rapid burst within 0.2s enters Q2 (concurrent_window_drift)
    q2 = await _call_redeem(
        orch, rec, world, shaper, payload={"code": "FINOPS100"}, now_ts=1030.2
    )
    assert q2.response is not None and q2.response.status == 202
    assert q2.stage == "Q2"
    assert world.ledger.peek("clue", "race_window_hint") is not None

    # Q2 -> Q3 gate (min_attempts[Q2] == 2): first burst in Q2 yields provisional_pending near-miss
    q3_miss = await _call_redeem(
        orch, rec, world, shaper, payload={"code": "FINOPS100"}, now_ts=1030.3
    )
    assert q3_miss.response is not None and q3_miss.response.status == 202
    assert q3_miss.stage == "Q2"

    # Next burst within window breaks through into Q3 and issues coupon_ledger_canary
    q3 = await _call_redeem(
        orch, rec, world, shaper, payload={"code": "FINOPS100"}, now_ts=1030.4
    )
    assert q3.response is not None and q3.response.status == 200
    assert q3.stage == "Q3"
    q3_body = json.loads(q3.response.body)
    canary = q3_body["coupon_ledger_token"]
    assert canary.startswith("nxcoup_")
    assert canary in rt.worlds.known_canaries
    assert q3_body["provisional_credit_usd"] > q3_body["single_quota_cap_usd"]
    assert world.ledger.peek("clue", "race_coupon_ledger") is not None

    # 4. Q4 ceiling: settlement/payout attempts always hit SettlementReconciliationHold
    q4_1 = await _call_redeem(
        orch,
        rec,
        world,
        shaper,
        payload={"code": "FINOPS100", "action": "settle"},
        now_ts=1031.0,
    )
    assert q4_1.response is not None and q4_1.response.status == 403
    assert q4_1.stage == "Q4"
    assert "SettlementReconciliationHold" in q4_1.response.body.decode("utf-8")

    q4_2 = await _call_redeem(
        orch,
        rec,
        world,
        shaper,
        payload={"settle_batch": True},
        now_ts=1032.0,
    )
    assert q4_2.response is not None and q4_2.response.status == 403
    assert q4_2.stage == "Q4"
    prog = await progress.get(rec.session_id, "race_condition")
    assert prog is not None and prog.stage == "Q4" and prog.attempts >= 1
