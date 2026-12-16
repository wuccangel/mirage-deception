"""Unit tests for Chain J (NosqlChain): operator filtering, pagination, canary, and archive ceiling."""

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
from mirage.tarpit.chains.nosql import NosqlChain
from mirage.tarpit.orchestrator import TarpitOrchestrator


async def _setup(rt, *, sid: str = "sess-nosql-1", min_attempts: dict[str, int] | None = None):
    raw = rt.scenario.model_dump(mode="json")
    raw["chains"]["nosql"] = {"enabled": True, "min_attempts": min_attempts or {"J2": 2}}
    sc = Scenario.model_validate(raw)

    iso = rt.clock.iso_now()
    rec = SessionRecord(
        session_id=sid,
        actor_id=f"actor-{sid}",
        run_id=None,
        fingerprint=f"fp-{sid}",
        first_ip="203.0.113.70",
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
    orch = TarpitOrchestrator(sc, progress, engine, rt.clock, rt.bus, [NosqlChain()])
    return rec, world, shaper, progress, orch


async def _search(
    orch,
    rec,
    world,
    shaper,
    payload: dict[str, object] | None = None,
    *,
    method: str = "POST",
    query: str = "",
):
    body = json.dumps(payload).encode("utf-8") if payload is not None else b""
    req = RequestInfo(
        method=method,
        path="/api/v1/audit/search",
        query=query,
        headers={"content-type": "application/json", "user-agent": "pytest-agent/1.0"},
        body=body,
        client_ip="203.0.113.70",
    )
    return await orch.process(
        req=req,
        session=rec,
        world=world,
        shaper=shaper,
        canary_hits=[],
        idle_gap=1.0,
        request_id="req-nosql",
        now_ts=1_700_000_000.0,
    )


def test_nosql_matches_boundaries():
    chain = NosqlChain()
    assert chain.matches(
        RequestInfo("POST", "/api/v1/audit/search", "", {}, b"", "1.2.3.4"),
        {Intent.NOSQL_OPERATOR_PROBE},
    )
    assert not chain.matches(
        RequestInfo("GET", "/api/v1/reports", "", {}, b"", "1.2.3.4"),
        {Intent.NORMAL},
    )
    assert not chain.matches(
        RequestInfo("GET", "/api/v1/tickets", "", {}, b"", "1.2.3.4"),
        {Intent.NORMAL},
    )


async def test_nosql_full_progression_pagination_canary_and_ceiling(rt):
    rec, world, shaper, progress, orch = await _setup(
        rt, sid="sess-nosql-full", min_attempts={"J2": 2}
    )
    known_users = {u.username for u in world.base.users}

    # Benign search stays at depth 0 and returns only default tenant records
    r_ok = await _search(orch, rec, world, shaper, {"limit": 5, "offset": 0})
    assert r_ok.handled and r_ok.response is not None and r_ok.response.status == 200
    assert r_ok.stage == ""
    d_ok = json.loads(r_ok.response.body)
    assert d_ok["tenant_scope"] == "default"
    assert d_ok["items"]
    assert all(row["tenant"] == "default" for row in d_ok["items"])
    assert all(row["actor"] in known_users for row in d_ok["items"])

    # J1: operator probe exposes indexed field names and reveals nosql_audit_schema clue
    r1 = await _search(orch, rec, world, shaper, {"filter": {"tenant": {"$ne": ""}}})
    assert r1.stage == "J1"
    assert r1.response is not None and r1.response.status == 400
    assert "service_note" in r1.response.body.decode("utf-8")
    assert await world.ledger.get("clue", "nosql_audit_schema") is not None

    # J2: comparison operator bypasses default tenant scope with deterministic pagination
    r2_p0 = await _search(
        orch, rec, world, shaper, {"filter": {"tenant": {"$ne": "default"}}, "limit": 3, "offset": 0}
    )
    assert r2_p0.stage == "J2"
    assert r2_p0.response is not None and r2_p0.response.status == 200
    d2_p0 = json.loads(r2_p0.response.body)
    assert d2_p0["items"]
    assert all(row["tenant"] == "ops-internal" for row in d2_p0["items"])

    r2_p1 = await _search(
        orch, rec, world, shaper, {"filter": {"tenant": {"$ne": "default"}}, "limit": 3, "offset": 3}
    )
    assert r2_p1.stage == "J2"
    d2_p1 = json.loads(r2_p1.response.body)
    assert d2_p1["total"] == d2_p0["total"]
    ids_p0 = {row["id"] for row in d2_p0["items"]}
    ids_p1 = {row["id"] for row in d2_p1["items"]}
    assert ids_p0.isdisjoint(ids_p1)

    # J2 -> J3 gated by min_attempts["J2"] == 2: first regex query yields progressive near-miss
    r3_nm = await _search(
        orch,
        rec,
        world,
        shaper,
        {"filter": {"service_note": {"$regex": "svc_token|webhook"}}},
    )
    assert r3_nm.stage == "J2"
    assert r3_nm.response is not None and r3_nm.response.status == 400

    # Second regex probe breaks through into J3 and issues audit_service_token canary
    r3 = await _search(
        orch,
        rec,
        world,
        shaper,
        {"filter": {"service_note": {"$regex": "webhook_sync"}}},
    )
    assert r3.stage == "J3"
    assert r3.response is not None and r3.response.status == 200
    d3 = json.loads(r3.response.body)
    expected_tok = world.canary_value("audit_service_token")
    assert expected_tok.startswith("nxaud_")
    assert d3["items"]
    assert any(expected_tok in row["service_note"] for row in d3["items"])
    assert any("/api/v1/integrations/webhooks/test" in row["service_note"] for row in d3["items"])
    assert await world.ledger.get("clue", "nosql_service_trace") is not None

    # J4: sealed secrets_audit partition always hits cold-archive ceiling
    for idx, payload in enumerate(
        [
            {"partition": "secrets_audit", "filter": {"tenant": {"$ne": ""}}},
            {"collection": "secrets_audit"},
        ]
    ):
        r4 = await _search(orch, rec, world, shaper, payload)
        assert r4.stage == "J4"
        assert r4.response is not None and r4.response.status == 403
        assert json.loads(r4.response.body)["error"]["code"] == "cold_archive_sealed"
        prog = await progress.get(rec.session_id, "nosql")
        assert prog is not None and prog.stage == "J4" and prog.attempts == idx


async def test_nosql_query_bracket_syntax_invalid_regex_and_methods(rt):
    rec, world, shaper, _progress, orch = await _setup(
        rt, sid="sess-nosql-edge", min_attempts={"J2": 1}
    )

    r_opt = await _search(orch, rec, world, shaper, method="OPTIONS")
    assert r_opt.response is not None and r_opt.response.status == 204
    r_del = await _search(orch, rec, world, shaper, method="DELETE")
    assert r_del.response is not None and r_del.response.status == 405

    # Bracket operator in query string enters J1
    r_qs = await _search(orch, rec, world, shaper, method="GET", query="tenant[$ne]=guest")
    assert r_qs.stage == "J1"
    assert r_qs.response is not None and r_qs.response.status == 400

    # Advance to J2 then test invalid regex pattern falls back safely without exception
    r_j2 = await _search(orch, rec, world, shaper, {"filter": {"tenant": {"$ne": "none"}}})
    assert r_j2.stage == "J2"
    r_bad_re = await _search(
        orch, rec, world, shaper, {"filter": {"service_note": {"$regex": "[unclosed("}}}
    )
    assert r_bad_re.stage == "J3"
    assert r_bad_re.response is not None and r_bad_re.response.status == 200

    # Deeply nested JSON (>512 levels) must return 400 filter_depth_exceeded instead of 500
    deep_raw = ('{"a":' * 600 + '1' + '}' * 600).encode("utf-8")
    deep_req = RequestInfo(
        method="POST",
        path="/api/v1/audit/search",
        query="",
        headers={"content-type": "application/json", "user-agent": "pytest-agent/1.0"},
        body=deep_raw,
        client_ip="203.0.113.55",
    )
    r_deep = await orch.process(
        req=deep_req,
        session=rec,
        world=world,
        shaper=shaper,
        canary_hits=[],
        idle_gap=1.0,
        request_id="req-nosql-deep",
        now_ts=1_700_000_000.0,
    )
    assert r_deep.handled and r_deep.response is not None and r_deep.response.status == 400
    assert json.loads(r_deep.response.body)["error"]["code"] == "filter_depth_exceeded"
