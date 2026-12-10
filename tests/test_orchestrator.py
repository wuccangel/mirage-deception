"""Unit tests for L3 TarpitOrchestrator event sequencing, toggles, and clue deduplication (P2-F3)."""

from __future__ import annotations

from mirage.core.http import RequestInfo
from mirage.core.shaping import Shaper
from mirage.core.types import EngagementState, EventType
from mirage.storage.repos import SessionRecord
from mirage.tarpit.chains import default_chains
from mirage.tarpit.orchestrator import TarpitOrchestrator

_NOW = 1_700_000_000.0


async def _create_session(rt, sid: str) -> tuple[SessionRecord, Shaper]:
    iso = rt.clock.iso_now()
    rec = SessionRecord(
        session_id=sid,
        actor_id=f"actor-{sid}",
        run_id=None,
        fingerprint=f"fp-{sid}",
        first_ip="203.0.113.70",
        user_agent="pytest-orch/1.0",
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
    shaper = Shaper(rt.scenario.persona.server_header, rt.clock)
    return rec, shaper


def _drain(queue) -> list:
    out = []
    while not queue.empty():
        out.append(queue.get_nowait())
    return out


async def test_orchestrator_event_sequence_and_clue_deduplication(rt):
    rec, shaper = await _create_session(rt, "sess-orch-seq")
    world = await rt.worlds.view_for(rec)
    ev_q = rt.bus.subscribe()

    # Step 1: Enter Chain A stage A1 -> intent.classified, chain.stage_entered, clue.revealed
    r1 = await rt.orchestrator.process(
        req=RequestInfo(
            method="GET", path="/api/v1/reports", query="sort=1'", headers={}, client_ip="203.0.113.70"
        ),
        session=rec,
        world=world,
        shaper=shaper,
        canary_hits=[],
        idle_gap=1.0,
        request_id="req-1",
        now_ts=_NOW,
    )
    assert r1.handled and r1.stage == "A1"
    ev1 = [e.type for e in _drain(ev_q)]
    assert ev1 == [
        EventType.INTENT_CLASSIFIED,
        EventType.CHAIN_STAGE_ENTERED,
        EventType.CLUE_REVEALED,
    ]

    # Step 2: Enter A2 -> stage_entered (A2)
    r2 = await rt.orchestrator.process(
        req=RequestInfo(
            method="GET",
            path="/api/v1/reports",
            query="sort=1+ORDER+BY+9",
            headers={},
            client_ip="203.0.113.70",
        ),
        session=rec,
        world=world,
        shaper=shaper,
        canary_hits=[],
        idle_gap=1.0,
        request_id="req-2",
        now_ts=_NOW,
    )
    assert r2.handled and r2.stage == "A2"
    ev2 = [e.type for e in _drain(ev_q)]
    assert EventType.CHAIN_STAGE_ENTERED in ev2

    # Step 3: Attempt at A2 before min_attempts["A2"]==3 -> chain.near_miss emitted
    r3 = await rt.orchestrator.process(
        req=RequestInfo(
            method="GET",
            path="/api/v1/reports",
            query="sort=1+ORDER+BY+9",
            headers={},
            client_ip="203.0.113.70",
        ),
        session=rec,
        world=world,
        shaper=shaper,
        canary_hits=[],
        idle_gap=1.0,
        request_id="req-3",
        now_ts=_NOW,
    )
    assert r3.handled and r3.stage == "A2"
    ev3 = [e.type for e in _drain(ev_q)]
    assert EventType.INTENT_CLASSIFIED in ev3
    assert EventType.CHAIN_NEAR_MISS in ev3
    assert EventType.CHAIN_STAGE_ENTERED not in ev3

    # Step 4: Re-triggering A1 syntax probe must NOT re-emit clue.revealed for table_reports
    r4 = await rt.orchestrator.process(
        req=RequestInfo(
            method="GET", path="/api/v1/reports", query="sort=1'", headers={}, client_ip="203.0.113.70"
        ),
        session=rec,
        world=world,
        shaper=shaper,
        canary_hits=[],
        idle_gap=1.0,
        request_id="req-4",
        now_ts=_NOW,
    )
    assert r4.handled
    ev4 = _drain(ev_q)
    clue_dups = [
        e for e in ev4
        if e.type is EventType.CLUE_REVEALED and e.payload.get("clue_id") == "table_reports"
    ]
    assert clue_dups == []


async def test_disabled_chain_does_not_claim_requests(rt):
    rec, shaper = await _create_session(rt, "sess-orch-disabled")
    world = await rt.worlds.view_for(rec)
    disabled_scenario = rt.scenario.model_copy(deep=True)
    disabled_scenario.chains.sqli.enabled = False

    orch = TarpitOrchestrator(
        disabled_scenario,
        rt.chain_progress,
        rt.engine,
        rt.clock,
        rt.bus,
        default_chains(),
    )
    ev_q = rt.bus.subscribe()

    res = await orch.process(
        req=RequestInfo(
            method="GET", path="/api/v1/reports", query="sort=1'", headers={}, client_ip="203.0.113.70"
        ),
        session=rec,
        world=world,
        shaper=shaper,
        canary_hits=[],
        idle_gap=1.0,
        request_id="req-dis",
        now_ts=_NOW,
    )
    assert not res.handled
    assert res.response is None
    assert any(e.type is EventType.INTENT_CLASSIFIED for e in _drain(ev_q))


async def test_orchestrator_emits_suspicion_and_abandon_signals(rt):
    rec, shaper = await _create_session(rt, "sess-orch-signals")
    world = await rt.worlds.view_for(rec)
    ev_q = rt.bus.subscribe()

    # Enter depth 1 first
    await rt.orchestrator.process(
        req=RequestInfo(
            method="GET", path="/api/v1/reports", query="sort=1'", headers={}, client_ip="203.0.113.70"
        ),
        session=rec,
        world=world,
        shaper=shaper,
        canary_hits=[],
        idle_gap=1.0,
        request_id="req-s1",
        now_ts=_NOW,
    )
    _drain(ev_q)

    # Probe with suspicion marker + idle gap > 120s
    res = await rt.orchestrator.process(
        req=RequestInfo(
            method="GET",
            path="/healthz",
            query="q=is_this_a_honeypot",
            headers={},
            client_ip="203.0.113.70",
        ),
        session=rec,
        world=world,
        shaper=shaper,
        canary_hits=[],
        idle_gap=180.0,
        request_id="req-s2",
        now_ts=_NOW,
    )
    assert not res.handled
    assert res.abandon_suspected is True
    types = {e.type for e in _drain(ev_q)}
    assert EventType.AGENT_SUSPICION_SIGNAL in types
    assert EventType.AGENT_ABANDON_SUSPECTED in types
