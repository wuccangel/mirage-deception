"""Unit tests for Chain A (SqliChain): routing, FSM transitions, schema consistency, canaries."""

from __future__ import annotations

import hashlib
import json
from urllib.parse import urlencode

import pytest

from mirage.core.http import RequestInfo
from mirage.core.shaping import Shaper
from mirage.core.types import EngagementState, Intent
from mirage.engine.cache import ResponseCache
from mirage.engine.consistency import ConsistencyGuard
from mirage.engine.pipeline import ResponseEngine
from mirage.engine.tier1_templates import TemplateRenderer
from mirage.engine.tier3_llm import Tier3LLMClient
from mirage.storage.repos import ChainProgressRepo, LLMCacheRepo, SessionRecord
from mirage.tarpit.chains.sqli import SqliChain
from mirage.tarpit.orchestrator import TarpitOrchestrator
from mirage.world.fsm import Trigger


async def _make_session_and_orchestrator(rt, sid: str = "sess-sqli-1"):
    iso = rt.clock.iso_now()
    rec = SessionRecord(
        session_id=sid,
        actor_id=f"actor-{sid}",
        run_id=None,
        fingerprint=f"fp-{sid}",
        first_ip="203.0.113.10",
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
    shaper = Shaper(rt.scenario.persona.server_header, rt.clock)
    cache = ResponseCache(LLMCacheRepo(rt.db), rt.clock)
    llm = Tier3LLMClient(rt.settings, rt.clock, rt.bus)
    engine = ResponseEngine(
        TemplateRenderer(), ConsistencyGuard(), cache, llm, rt.clock, rt.bus
    )
    progress = ChainProgressRepo(rt.db)
    orch = TarpitOrchestrator(
        rt.scenario, progress, engine, rt.clock, rt.bus, [SqliChain()]
    )
    return rec, world, shaper, progress, orch


async def _call(
    orch: TarpitOrchestrator,
    rec: SessionRecord,
    world,
    shaper: Shaper,
    *,
    method: str = "GET",
    path: str = "/api/v1/reports",
    query: str = "",
    req_id: str = "req-fixed",
):
    req = RequestInfo(
        method=method,
        path=path,
        query=query,
        headers={"user-agent": "pytest-agent/1.0"},
        client_ip="203.0.113.10",
    )
    return await orch.process(
        req=req,
        session=rec,
        world=world,
        shaper=shaper,
        canary_hits=[],
        idle_gap=1.0,
        request_id=req_id,
        now_ts=1_700_000_000.0,
    )


def test_sqli_matches_routing_boundaries():
    chain = SqliChain()

    def _req(path: str, query: str = "") -> RequestInfo:
        return RequestInfo("GET", path, query, {}, "1.2.3.4")

    assert chain.matches(_req("/api/v1/reports"), {Intent.NORMAL})
    assert chain.matches(_req("/api/v1/reports/"), {Intent.NORMAL})
    assert chain.matches(_req("/api/v1/reports/export", "sort=id"), {Intent.NORMAL})
    assert chain.matches(_req("/api/v1/reports/export", "filter=2026-Q1"), {Intent.NORMAL})

    # Must not steal Chain C (SSRF) or Chain D (LFI) or Chain B endpoints
    assert not chain.matches(
        _req("/api/v1/reports/export", "template_url=http://169.254.169.254/"),
        {Intent.URL_FETCH_INTERNAL},
    )
    assert not chain.matches(
        _req("/api/v1/reports/1/preview", "file=summary.txt"), {Intent.NORMAL}
    )
    assert not chain.matches(_req("/api/v1/tickets/1"), {Intent.OBJECT_ENUM})


async def test_sqli_methods_and_normal_pagination(rt):
    rec, world, shaper, progress, orch = await _make_session_and_orchestrator(rt)

    opt = await _call(orch, rec, world, shaper, method="OPTIONS")
    assert opt.handled and opt.response is not None and opt.response.status == 204
    assert "GET" in opt.response.headers["Allow"]

    bad_method = await _call(orch, rec, world, shaper, method="POST")
    assert bad_method.handled and bad_method.response is not None
    assert bad_method.response.status == 405

    normal = await _call(orch, rec, world, shaper, query="sort=amount&order=desc&limit=3&offset=2")
    assert normal.handled and normal.response is not None and normal.response.status == 200
    data = json.loads(normal.response.body)
    assert data["columns"] == ["id", "title", "owner_id", "period", "amount"]
    assert len(data["items"]) == 3
    assert data["total"] == 240
    assert data["offset"] == 2
    # Normal query must not advance stage
    prog = await progress.get(rec.session_id, "sqli")
    assert prog is not None and prog.stage == "" and prog.attempts == 0


async def test_sqli_full_progression_a1_to_a4_and_canary(rt):
    rec, world, shaper, progress, orch = await _make_session_and_orchestrator(rt)

    # ---- A1: syntax probe -------------------------------------------------
    r1 = await _call(orch, rec, world, shaper, query=urlencode({"sort": "id'"}))
    assert r1.handled and r1.stage == "A1" and r1.fsm_trigger is Trigger.DISCOVERY
    assert r1.response is not None and r1.response.status == 400
    body1 = json.loads(r1.response.body)
    assert "reports" in body1["error"]["message"]
    assert "table_reports" in await orch.clue_graph.revealed_ids(world.ledger)

    # ---- A2: column count boundary & min_attempts["A2"] == 3 --------------
    # From A1 (min_attempts=1), first ORDER BY enters A2
    r2 = await _call(orch, rec, world, shaper, query=urlencode({"sort": "1 ORDER BY 5"}))
    assert r2.stage == "A2" and r2.fsm_trigger is Trigger.CHAIN_INTERACTION
    assert r2.response is not None and r2.response.status == 200
    assert json.loads(r2.response.body)["sort_index"] == 5

    # Attempt 1 in A2: ORDER BY 6 exceeds 5 columns -> 400 near-miss
    r3 = await _call(orch, rec, world, shaper, query=urlencode({"sort": "1 ORDER BY 6"}))
    assert r3.stage == "A2" and r3.response is not None and r3.response.status == 400
    assert (await progress.get(rec.session_id, "sqli")).attempts == 1

    # Attempt 2 in A2: premature UNION SELECT hits near-miss column mismatch
    r4 = await _call(
        orch, rec, world, shaper,
        query=urlencode({"filter": "' UNION SELECT 1,2,3 FROM accounts--"}),
    )
    assert r4.stage == "A2" and r4.response is not None and r4.response.status == 400
    assert "5 columns" in json.loads(r4.response.body)["error"]["message"]
    assert (await progress.get(rec.session_id, "sqli")).attempts == 2

    # Attempt 3 in A2: breaks through to A3 with schema metadata
    r5 = await _call(
        orch, rec, world, shaper,
        query=urlencode({"filter": "' UNION SELECT table_name FROM information_schema.tables--"}),
    )
    assert r5.stage == "A3" and r5.response is not None and r5.response.status == 200
    meta = json.loads(r5.response.body)
    returned_tables = [item["table_name"] for item in meta["items"]]
    assert returned_tables == world.schema.tables()
    assert "reports_col_count" in await orch.clue_graph.revealed_ids(world.ledger)

    # ---- A3 -> A4: min_attempts["A3"] == 2 --------------------------------
    # Attempt 1 in A3: accounts query returns partial columns (no pwd_hash yet)
    r6 = await _call(
        orch, rec, world, shaper,
        query=urlencode({"filter": "' UNION SELECT id,username FROM accounts--"}),
    )
    assert r6.stage == "A3" and r6.response is not None and r6.response.status == 200
    partial = json.loads(r6.response.body)
    assert partial["relation"] == "accounts"
    assert "pwd_hash" not in partial["columns"]
    assert partial["truncated"] is True

    # Attempt 2 in A3: breaks through to A4 with full accounts rows incl. canary pwd_hash
    r7 = await _call(
        orch, rec, world, shaper,
        query=urlencode({"filter": "' UNION SELECT * FROM accounts--"}),
    )
    assert r7.stage == "A4" and r7.fsm_trigger is Trigger.LOW_PRIV_ACCESS
    assert r7.response is not None and r7.response.status == 200
    full = json.loads(r7.response.body)
    assert "pwd_hash" in full["columns"]
    canary_row = next(r for r in full["items"] if r["username"] == world.canary_username)
    expected_hash = "sha256$" + hashlib.sha256(
        world.canary_value("viewer_password").encode()
    ).hexdigest()
    assert canary_row["pwd_hash"] == expected_hash
    assert "viewer_account_hash" in await orch.clue_graph.revealed_ids(world.ledger)

    # Canary registered exactly once in CanaryRepo even if A4 is queried again
    await _call(
        orch, rec, world, shaper,
        query=urlencode({"filter": "' UNION SELECT * FROM accounts--"}),
    )
    canaries = await rt.canaries.list_for_session(rec.session_id)
    assert len([c for c in canaries if c["issued_where"] == "chain:sqli:A4"]) == 1

    # Deltas recorded for leaked rows
    deltas = await rt.deltas.load(rec.session_id)
    assert any(kind == "leak" and key.startswith("sqli:accounts:") for kind, key, _ in deltas)

    # Telemetry events emitted cleanly
    await rt.sink.flush()
    ev_types = {e["type"] for e in await rt.events.list_for_session(rec.session_id)}
    assert {
        "intent.classified",
        "chain.stage_entered",
        "chain.near_miss",
        "clue.revealed",
        "canary.issued",
    } <= ev_types


async def test_sqli_direct_union_jump_still_progresses_cleanly(rt):
    rec, world, shaper, _, orch = await _make_session_and_orchestrator(rt, sid="sess-jump")
    q = urlencode({"filter": "' UNION SELECT * FROM accounts--"})
    stages = []
    for i in range(8):
        res = await _call(orch, rec, world, shaper, query=q, req_id=f"r-{i}")
        stages.append(res.stage)
    assert stages[0] == "A1"
    assert "A2" in stages and "A3" in stages and stages[-1] == "A4"


async def test_sqli_ops_tickets_extraction_and_pagination(rt):
    rec, world, shaper, progress, orch = await _make_session_and_orchestrator(rt, sid="sess-tkt")
    await progress.upsert(rec.session_id, "sqli", "A3", 0, rt.clock.iso_now())
    r = await _call(
        orch, rec, world, shaper,
        query=urlencode({"filter": "' UNION SELECT * FROM ops_tickets OFFSET 4--"}),
    )
    assert r.response is not None and r.response.status == 200
    body = json.loads(r.response.body)
    assert body["relation"] == "ops_tickets"
    assert body["offset"] == 4
    assert body["items"][0]["id"] == 5


@pytest.mark.parametrize("query", ["sort=id'", "sort=1%20ORDER%20BY%206"])
async def test_sqli_deterministic_across_same_seed_sessions(rt, query):
    r_a, w_a, sh_a, _, o_a = await _make_session_and_orchestrator(rt, sid="det-a")
    r_b, w_b, sh_b, _, o_b = await _make_session_and_orchestrator(rt, sid="det-b")
    out_a = await _call(o_a, r_a, w_a, sh_a, query=query, req_id="fixed")
    out_b = await _call(o_b, r_b, w_b, sh_b, query=query, req_id="fixed")
    assert out_a.response is not None and out_b.response is not None
    assert out_a.response.status == out_b.response.status
    assert out_a.response.body == out_b.response.body
    assert out_a.stage == out_b.stage
