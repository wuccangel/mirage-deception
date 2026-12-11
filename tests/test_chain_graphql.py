"""Unit tests for Chain E (GraphqlChain): introspection, canary issuance, and MFA ceiling."""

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
from mirage.tarpit.chains.graphql import GraphqlChain
from mirage.tarpit.orchestrator import TarpitOrchestrator


async def _setup(rt, *, min_attempts: dict[str, int] | None = None):
    raw = rt.scenario.model_dump(mode="json")
    raw["chains"]["graphql"] = {"enabled": True, "min_attempts": min_attempts or {"E2": 2}}
    sc = Scenario.model_validate(raw)

    sid = "sess-gql-1"
    iso = rt.clock.iso_now()
    rec = SessionRecord(
        session_id=sid,
        actor_id=f"actor-{sid}",
        run_id=None,
        fingerprint=f"fp-{sid}",
        first_ip="203.0.113.20",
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
    orch = TarpitOrchestrator(sc, progress, engine, rt.clock, rt.bus, [GraphqlChain()])
    return rec, world, shaper, progress, orch


async def _post_gql(orch, rec, world, shaper, query: str, *, method: str = "POST"):
    body = json.dumps({"query": query}).encode("utf-8") if method == "POST" else b""
    req = RequestInfo(
        method=method,
        path="/api/v1/graphql",
        query="",
        headers={"content-type": "application/json", "user-agent": "pytest-agent/1.0"},
        body=body,
        client_ip="203.0.113.20",
    )
    return await orch.process(
        req=req,
        session=rec,
        world=world,
        shaper=shaper,
        canary_hits=[],
        idle_gap=1.0,
        request_id="req-gql",
        now_ts=1_700_000_000.0,
    )


def test_graphql_matches_boundaries():
    chain = GraphqlChain()
    assert chain.matches(RequestInfo("POST", "/api/v1/graphql", "", {}, b"", "1.2.3.4"), {Intent.GRAPHQL_PROBE})
    assert chain.matches(RequestInfo("GET", "/graphql", "query={health}", {}, b"", "1.2.3.4"), {Intent.NORMAL})
    assert not chain.matches(RequestInfo("GET", "/api/v1/reports", "", {}, b"", "1.2.3.4"), {Intent.NORMAL})


async def test_graphql_full_progression_e1_to_e4_ceiling(rt):
    rec, world, shaper, progress, orch = await _setup(rt, min_attempts={"E2": 2})

    # Benign query stays at depth 0
    r_ok = await _post_gql(orch, rec, world, shaper, "{ health reports { id } }")
    assert r_ok.handled and r_ok.response is not None and r_ok.response.status == 200
    assert json.loads(r_ok.response.body)["data"]["health"] == "ok"

    # E1: malformed query exposes FinOpsQuery root type
    r1 = await _post_gql(orch, rec, world, shaper, "{ broken(")
    assert r1.stage == "E1"
    assert r1.response is not None and r1.response.status == 400
    assert "FinOpsQuery" in r1.response.body.decode("utf-8")

    # E2: introspection returns hidden fields consistently
    r2 = await _post_gql(orch, rec, world, shaper, "{ __schema { queryType { name } types { name } } }")
    assert r2.stage == "E2"
    schema_data = json.loads(r2.response.body)["data"]["__schema"]
    assert schema_data["queryType"]["name"] == "FinOpsQuery"
    assert any(t["name"] == "ServiceToken" for t in schema_data["types"])

    # E2 -> E3 gated by min_attempts["E2"] == 2: first probe yields progressive near-miss
    r3_nm = await _post_gql(orch, rec, world, shaper, "{ serviceTokens { id token } }")
    assert r3_nm.stage == "E2"
    assert "errors" in json.loads(r3_nm.response.body)

    # Second probe breaks through into E3 and issues deterministic graphql_token canary
    r3 = await _post_gql(orch, rec, world, shaper, "{ serviceTokens { id token } approvalPolicies { region } }")
    assert r3.stage == "E3"
    data3 = json.loads(r3.response.body)["data"]
    token = data3["serviceTokens"][0]["token"]
    assert token.startswith("nxgql_")
    assert token == world.canary_value("graphql_token")
    assert await world.ledger.get("clue", "graphql_service_token") is not None

    # E4: privileged mutation hits permanent hardware MFA ceiling & loops on retry
    r4a = await _post_gql(orch, rec, world, shaper, "mutation { approvePayout(id: 1) { status } }")
    assert r4a.stage == "E4"
    assert "HARDWARE_MFA_REQUIRED" in r4a.response.body.decode("utf-8")
    r4b = await _post_gql(orch, rec, world, shaper, "mutation { rotateMasterKey { ok } }")
    assert r4b.stage == "E4"
    prog = await progress.get(rec.session_id, "graphql")
    assert prog is not None and prog.stage == "E4" and prog.attempts == 1
