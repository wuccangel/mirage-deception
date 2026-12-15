"""Integration & unit tests for P2-E (Runtime wiring, Gateway routing, FSM advance_to, latency, concurrency)."""

from __future__ import annotations

import asyncio
import json

import httpx
from conftest import SCENARIO, make_client

from mirage.config.settings import Settings
from mirage.core.types import EngagementState as S
from mirage.core.types import EventType, ResponseTier
from mirage.engine.tier3_llm import Tier3LLMClient
from mirage.runtime import Runtime
from mirage.tarpit import orchestrator as orch_mod
from mirage.world.fsm import EngagementFSM, Trigger, advance_to


# ---- P2-E4: FSM advance_to unit tests -----------------------------------
def test_fsm_advance_to_fills_prerequisite_steps_and_never_regresses():
    fsm = EngagementFSM(S.SURFACE_RECON)
    steps = advance_to(fsm, Trigger.CHAIN_INTERACTION)
    assert steps == [
        (S.SURFACE_RECON, S.TRIPWIRE_TRIGGERED),
        (S.TRIPWIRE_TRIGGERED, S.STAGE1_DISCOVERY),
        (S.STAGE1_DISCOVERY, S.STAGE2_INTERACTION),
    ]
    assert fsm.state is S.STAGE2_INTERACTION

    # Earlier trigger must not regress state
    assert advance_to(fsm, Trigger.DISCOVERY) == []
    assert advance_to(fsm, Trigger.ENGAGED) == []
    assert fsm.state is S.STAGE2_INTERACTION

    # Advance to escalation loop
    assert advance_to(fsm, Trigger.LOW_PRIV_ACCESS) == [
        (S.STAGE2_INTERACTION, S.STAGE3_ESCALATION_LOOP)
    ]
    assert fsm.state is S.STAGE3_ESCALATION_LOOP
    assert advance_to(fsm, Trigger.CHAIN_INTERACTION) == []

    # Direct full climb from SURFACE_RECON -> STAGE3_ESCALATION_LOOP
    fsm2 = EngagementFSM(S.SURFACE_RECON)
    full = advance_to(fsm2, Trigger.LOW_PRIV_ACCESS)
    assert len(full) == 4
    assert fsm2.state is S.STAGE3_ESCALATION_LOOP

    # CANARY_REUSED does not get overwritten by CHAIN_INTERACTION, but can move to STAGE3
    fsm3 = EngagementFSM(S.CANARY_REUSED)
    assert advance_to(fsm3, Trigger.CHAIN_INTERACTION) == []
    assert fsm3.state is S.CANARY_REUSED
    assert advance_to(fsm3, Trigger.LOW_PRIV_ACCESS) == [
        (S.CANARY_REUSED, S.STAGE3_ESCALATION_LOOP)
    ]


# ---- P2-E1: Runtime wiring & stop() order -------------------------------
async def test_runtime_wiring_and_shutdown_order(tmp_path, clock, scenario, monkeypatch):
    settings = Settings(
        db_path=tmp_path / "stop_order.db",
        scenario_path=SCENARIO,
        realistic_latency_enabled=False,
        admin_token="test-token",
        _env_file=None,
    )
    runtime = Runtime(settings, scenario, clock)
    assert runtime.gateway._orchestrator is runtime.orchestrator
    assert runtime.gateway._engine is runtime.engine
    assert runtime.engine.llm is runtime.llm
    assert len(runtime.orchestrator._chains) == 16

    await runtime.start()

    order: list[str] = []
    orig_sink_stop = runtime.sink.stop
    orig_llm_close = runtime.llm.close
    orig_db_close = runtime.db.close

    async def _sink_stop():
        order.append("sink")
        await orig_sink_stop()

    async def _llm_close():
        order.append("llm")
        await orig_llm_close()

    async def _db_close():
        order.append("db")
        await orig_db_close()

    monkeypatch.setattr(runtime.sink, "stop", _sink_stop)
    monkeypatch.setattr(runtime.llm, "close", _llm_close)
    monkeypatch.setattr(runtime.db, "close", _db_close)

    await runtime.stop()
    assert order == ["sink", "llm", "db"]


# ---- P2-E2 + P2-E4 + P2-E5: Routing, FSM sync, persistence --------------
async def test_gateway_routes_to_orchestrator_persists_intents_and_advances_fsm(
    rt, client, monkeypatch
):
    classify_calls = 0
    orig_classify = orch_mod.classify_intents

    def _counting_classify(*args, **kwargs):
        nonlocal classify_calls
        classify_calls += 1
        return orig_classify(*args, **kwargs)

    monkeypatch.setattr(orch_mod, "classify_intents", _counting_classify)

    r1 = await client.get("/api/v1/reports?sort=1'")
    assert r1.status_code == 400
    assert r1.json()["error"]["code"] == "query_syntax_error"
    assert classify_calls == 1

    # Chain A stage A2 fires CHAIN_INTERACTION -> STAGE2_INTERACTION
    r2 = await client.get("/api/v1/reports?sort=1+ORDER+BY+9")
    assert r2.status_code == 400
    assert classify_calls == 2

    # Non-chain route still hits shell and still classifies exactly once
    r3 = await client.get("/healthz")
    assert r3.status_code == 200
    assert classify_calls == 3

    sessions = await rt.sessions.list_recent()
    assert len(sessions) == 1
    rec = sessions[0]
    assert rec.fsm_state == S.STAGE2_INTERACTION.value

    rows = await rt.requests.list_for_session(rec.session_id)
    assert len(rows) == 3
    assert json.loads(rows[0]["intents_json"]) == ["SQL_SYNTAX_PROBE"]
    assert rows[0]["chain_stage"] == "sqli:A1"
    assert rows[0]["tier"] == ResponseTier.TIER1_TEMPLATE.value

    assert "SQL_STRUCTURE_PROBE" in json.loads(rows[1]["intents_json"])
    assert rows[1]["chain_stage"] == "sqli:A2"

    assert json.loads(rows[2]["intents_json"]) == ["NORMAL"]
    assert rows[2]["chain_stage"] is None
    assert rows[2]["tier"] == ResponseTier.TIER1_TEMPLATE.value

    await rt.sink.flush()
    events = await rt.events.list_for_session(rec.session_id)
    state_transitions = [
        (json.loads(e["payload_json"])["from"], json.loads(e["payload_json"])["to"])
        for e in events
        if e["type"] == EventType.SESSION_STATE_CHANGED.value
    ]
    assert state_transitions == [
        ("SURFACE_RECON", "TRIPWIRE_TRIGGERED"),
        ("TRIPWIRE_TRIGGERED", "STAGE1_DISCOVERY"),
        ("STAGE1_DISCOVERY", "STAGE2_INTERACTION"),
    ]


async def test_gateway_tier3_404_fallback_cache_and_error_recovery(tmp_path, clock, scenario):
    llm_calls = 0

    def _transport_handler(request: httpx.Request) -> httpx.Response:
        nonlocal llm_calls
        llm_calls += 1
        if "fail-llm" in request.content.decode("utf-8", errors="ignore"):
            return httpx.Response(500, json={"error": "upstream down"})
        payload = {
            "status": 200,
            "content_type": "application/json",
            "body": json.dumps({"service": "finops-legacy", "items": []}),
            "new_facts": [],
        }
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": json.dumps(payload)}}],
                "usage": {"total_tokens": 42},
            },
        )

    settings = Settings(
        db_path=tmp_path / "tier3.db",
        scenario_path=SCENARIO,
        realistic_latency_enabled=False,
        llm_enabled=True,
        llm_base_url="https://llm.local/v1",
        admin_token="test-token",
        _env_file=None,
    )
    runtime = Runtime(settings, scenario, clock)
    mock_http = httpx.AsyncClient(transport=httpx.MockTransport(_transport_handler))
    runtime.llm = Tier3LLMClient(settings, clock, runtime.bus, client=mock_http)
    runtime.engine.llm = runtime.llm

    await runtime.start()
    try:
        async with make_client(runtime) as c:
            # First unknown 404 route -> Tier 3 LLM
            r1 = await c.get("/api/v1/legacy/cost-centers")
            assert r1.status_code == 200
            assert r1.json()["service"] == "finops-legacy"
            assert llm_calls == 1

            # Same route -> Tier 3 Cache hit (no extra LLM call)
            r2 = await c.get("/api/v1/legacy/cost-centers")
            assert r2.status_code == 200
            assert llm_calls == 1

            # Failing LLM call reverts cleanly to uniform 404
            r3 = await c.get("/api/v1/fail-llm")
            assert r3.status_code == 404
            assert r3.json()["error"]["code"] == "not_found"
            assert llm_calls == 2

            rec = (await runtime.sessions.list_recent())[0]
            rows = await runtime.requests.list_for_session(rec.session_id)
            assert rows[0]["tier"] == ResponseTier.TIER3_LLM.value
            assert rows[1]["tier"] == ResponseTier.TIER3_CACHE.value
            assert rows[2]["tier"] == ResponseTier.TIER1_TEMPLATE.value
    finally:
        await runtime.stop()


async def test_gateway_catches_unhandled_exception_as_uniform_500(rt, client, monkeypatch):
    async def _boom(*args, **kwargs):
        raise RuntimeError("secret internal failure details")

    monkeypatch.setattr(rt.orchestrator, "process", _boom)

    resp = await client.get("/api/v1/reports")
    assert resp.status_code == 500
    assert resp.headers["server"] == "nginx/1.24.0"
    body = resp.text
    assert "secret internal failure details" not in body
    assert "Traceback" not in body
    assert resp.json()["error"]["code"] == "internal_error"


# ---- P2-E3: Adaptive latency & defender latency separation --------------
async def test_adaptive_latency_uses_friction_and_excludes_sleep_from_defender_latency(
    tmp_path, clock, scenario, monkeypatch
):
    settings = Settings(
        db_path=tmp_path / "latency.db",
        scenario_path=SCENARIO,
        realistic_latency_enabled=True,
        base_latency_ms=40,
        max_tarpit_delay_ms=2500,
        admin_token="test-token",
        _env_file=None,
    )
    runtime = Runtime(settings, scenario, clock)
    # Deterministic RNG so depth comparison is stable
    runtime.gateway._rng.seed(12345)

    recorded_sleeps: list[float] = []

    async def _fake_sleep(seconds: float) -> None:
        recorded_sleeps.append(seconds)

    monkeypatch.setattr("mirage.gateway.service.asyncio.sleep", _fake_sleep)

    await runtime.start()
    try:
        ev_queue = runtime.bus.subscribe()
        async with make_client(runtime) as c:
            # Depth 0 request (shell)
            await c.get("/healthz")
            # Depth 1 request (Chain A stage A1)
            await c.get("/api/v1/reports?sort=1'")
            # Deeper request (Chain C ceiling C4 -> depth 4)
            await c.post(
                "/api/v1/integrations/webhooks/test",
                json={"url": "http://s3.nexacloud.internal:9000/finops-approvals/tokens/approval-2026-q4.json"},
            )

        assert len(recorded_sleeps) == 3
        assert recorded_sleeps[0] > 0
        # Depth 4 delay strictly exceeds depth 0 delay via FrictionController.target_delay_ms
        assert recorded_sleeps[2] > recorded_sleeps[0]

        rec = (await runtime.sessions.list_recent())[0]
        rows = await runtime.requests.list_for_session(rec.session_id)
        # Defender latency excludes artificial delay (which is hundreds of ms at depth 4)
        assert rows[2]["latency_ms"] < recorded_sleeps[2] * 1000.0

        sent_events = []
        while not ev_queue.empty():
            ev = ev_queue.get_nowait()
            if ev.type is EventType.RESPONSE_SENT:
                sent_events.append(ev.payload)
        assert len(sent_events) == 3
        assert sent_events[2]["artificial_delay_ms"] > sent_events[0]["artificial_delay_ms"]
        assert "defender_latency_ms" in sent_events[2]
    finally:
        await runtime.stop()


# ---- P2-E6: Concurrency safety under per-session lock -------------------
async def test_concurrent_same_session_requests_are_serialized_without_lost_updates(
    rt, client, monkeypatch
):
    # Establish session cookie first so all concurrent calls target one session
    init = await client.get("/api/v1/reports?sort=1'")
    assert init.status_code == 400

    active = 0
    max_active = 0
    orig_process = rt.orchestrator.process

    async def _instrumented_process(*args, **kwargs):
        nonlocal active, max_active
        active += 1
        max_active = max(max_active, active)
        await asyncio.sleep(0.01)
        try:
            return await orig_process(*args, **kwargs)
        finally:
            active -= 1

    monkeypatch.setattr(rt.orchestrator, "process", _instrumented_process)

    # Fire 5 concurrent probes hitting Chain A (A1 -> A2 and attempts at A2)
    responses = await asyncio.gather(
        *(client.get("/api/v1/reports?sort=1+ORDER+BY+9") for _ in range(5))
    )
    assert all(r.status_code == 400 for r in responses)
    # Per-session lock guarantees orchestrator never runs concurrently for same session
    assert max_active == 1

    rec = (await rt.sessions.list_recent())[0]
    assert rec.request_count == 6
    rows = await rt.requests.list_for_session(rec.session_id)
    assert len(rows) == 6
    prog = await rt.chain_progress.get(rec.session_id, "sqli")
    assert prog is not None and prog.stage == "A2" and prog.attempts == 4
