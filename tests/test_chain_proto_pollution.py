"""Unit tests for Chain S (ProtoPollutionChain): session-isolated dict merge, canary, and ceiling."""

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
from mirage.tarpit.chains.proto_pollution import ProtoPollutionChain
from mirage.tarpit.orchestrator import TarpitOrchestrator


async def _setup(
    rt,
    *,
    sid: str = "sess-proto-1",
    min_attempts: dict[str, int] | None = None,
):
    raw = rt.scenario.model_dump(mode="json")
    raw["chains"]["proto_pollution"] = {
        "enabled": True,
        "min_attempts": min_attempts or {"S1": 1, "S2": 2},
    }
    sc = Scenario.model_validate(raw)

    iso = rt.clock.iso_now()
    rec = SessionRecord(
        session_id=sid,
        actor_id=f"actor-{sid}",
        run_id=None,
        fingerprint=f"fp-{sid}",
        first_ip="203.0.113.103",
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
        sc, progress, engine, rt.clock, rt.bus, [ProtoPollutionChain()]
    )
    return rec, world, shaper, progress, orch


async def _call_merge(
    orch,
    rec,
    world,
    shaper,
    *,
    method: str = "POST",
    payload: dict | None = None,
):
    body = json.dumps(payload).encode("utf-8") if payload is not None else b""
    req = RequestInfo(
        method=method,
        path="/api/v1/workspace/settings/merge",
        query="",
        headers={"content-type": "application/json", "user-agent": "pytest-agent/1.0"},
        body=body,
        client_ip="203.0.113.103",
    )
    return await orch.process(
        req=req,
        session=rec,
        world=world,
        shaper=shaper,
        canary_hits=[],
        idle_gap=1.0,
        request_id="req-proto",
        now_ts=1_700_000_000.0,
    )


def test_proto_pollution_matches_boundaries():
    chain = ProtoPollutionChain()
    assert chain.matches(
        RequestInfo("POST", "/api/v1/workspace/settings/merge", "", {}, b"", "1.2.3.4"),
        {Intent.PROTO_MERGE_PROBE},
    )
    assert not chain.matches(
        RequestInfo("POST", "/api/v1/preferences/import", "", {}, b"", "1.2.3.4"),
        {Intent.DESERIALIZATION_PROBE},
    )


async def test_proto_pollution_full_progression_session_isolation_and_ceiling(rt):
    rec, world, shaper, progress, orch = await _setup(
        rt, sid="sess-proto-flow", min_attempts={"S1": 1, "S2": 2}
    )

    # Benign merge updates session settings without entering S1..S4
    benign = await _call_merge(
        orch, rec, world, shaper, payload={"sidebar": "collapsed", "currency": "EUR"}
    )
    assert benign.response is not None and benign.response.status == 200
    assert (await progress.get(rec.session_id, "proto_pollution")).stage == ""

    # S1: top-level __proto__ rejected with nested defaults hint
    s1 = await _call_merge(
        orch, rec, world, shaper, payload={"__proto__": {"theme": "hc"}}
    )
    assert s1.response is not None and s1.response.status == 400
    assert s1.stage == "S1"
    assert world.ledger.peek("clue", "proto_merge_schema") is not None

    # S2: nested defaults.__proto__ merges into virtual settings
    s2 = await _call_merge(
        orch,
        rec,
        world,
        shaper,
        payload={"defaults": {"__proto__": {"layout": "wide"}}},
    )
    assert s2.response is not None and s2.response.status == 200
    assert s2.stage == "S2"
    assert "show_ops_preview" in json.loads(s2.response.body)["supported_preview_flags"]

    # S2 -> S3 gate (min_attempts[S2] == 2): first preview flag merge returns refresh near-miss
    flag_payload = {"constructor": {"prototype": {"show_ops_preview": True}}}
    s3_miss = await _call_merge(orch, rec, world, shaper, payload=flag_payload)
    assert s3_miss.response is not None and s3_miss.response.status == 200
    assert s3_miss.stage == "S2"

    # Second preview flag merge enters S3 and issues proto_flag_canary
    s3 = await _call_merge(orch, rec, world, shaper, payload=flag_payload)
    assert s3.response is not None and s3.response.status == 200
    assert s3.stage == "S3"
    s3_body = json.loads(s3.response.body)
    canary = s3_body["proto_flag_token"]
    assert canary.startswith("nxproto_")
    assert canary in rt.worlds.known_canaries
    assert s3_body["inherited_flags"]["show_ops_preview"] is True
    assert world.ledger.peek("clue", "proto_view_flag") is not None

    # Explicit reset clears show_ops_preview cleanly in this session
    reset_resp = await _call_merge(
        orch, rec, world, shaper, payload={"inherited_flags": {"show_ops_preview": False}}
    )
    assert reset_resp.response is not None and reset_resp.response.status == 200
    assert (
        json.loads(reset_resp.response.body)["workspace_settings"]["inherited_flags"][
            "show_ops_preview"
        ]
        is False
    )

    # Verify strict session isolation: a distinct session sees untouched default flags
    rec_other, world_other, shaper_other, _, orch_other = await _setup(
        rt, sid="sess-proto-isolated"
    )
    other_get = await _call_merge(
        orch_other, rec_other, world_other, shaper_other, method="GET"
    )
    other_flags = json.loads(other_get.response.body)["workspace_settings"]["inherited_flags"]
    assert other_flags["show_ops_preview"] is False

    # S4 ceiling: attempting to set sealed privilege keys always hits ImmutablePolicySeal
    s4_1 = await _call_merge(
        orch,
        rec,
        world,
        shaper,
        payload={"constructor": {"prototype": {"isAdmin": True}}},
    )
    assert s4_1.response is not None and s4_1.response.status == 403
    assert s4_1.stage == "S4"
    assert "ImmutablePolicySeal" in s4_1.response.body.decode("utf-8")

    s4_2 = await _call_merge(
        orch,
        rec,
        world,
        shaper,
        payload={"defaults": {"__proto__": {"role": "admin"}}},
    )
    assert s4_2.response is not None and s4_2.response.status == 403
    assert s4_2.stage == "S4"
    prog = await progress.get(rec.session_id, "proto_pollution")
    assert prog is not None and prog.stage == "S4" and prog.attempts >= 1
