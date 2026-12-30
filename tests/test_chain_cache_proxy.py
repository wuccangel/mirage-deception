"""Unit tests for Chain U (CacheProxyChain): cache key diff, upstream routes, canary, ceiling."""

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
from mirage.tarpit.chains.cache_proxy import CacheProxyChain
from mirage.tarpit.orchestrator import TarpitOrchestrator


async def _setup(
    rt,
    *,
    sid: str = "sess-cache-1",
    min_attempts: dict[str, int] | None = None,
):
    raw = rt.scenario.model_dump(mode="json")
    raw["chains"]["cache_proxy"] = {
        "enabled": True,
        "min_attempts": min_attempts or {"U1": 1, "U2": 2},
    }
    sc = Scenario.model_validate(raw)

    iso = rt.clock.iso_now()
    rec = SessionRecord(
        session_id=sid,
        actor_id=f"actor-{sid}",
        run_id=None,
        fingerprint=f"fp-{sid}",
        first_ip="203.0.113.105",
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
    orch = TarpitOrchestrator(sc, progress, engine, rt.clock, rt.bus, [CacheProxyChain()])
    return rec, world, shaper, progress, orch


async def _call_status(
    orch,
    rec,
    world,
    shaper,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
):
    merged = {"user-agent": "pytest-agent/1.0"}
    if headers:
        merged.update(headers)
    req = RequestInfo(
        method=method,
        path="/api/v1/public/status",
        query="",
        headers=merged,
        body=b"",
        client_ip="203.0.113.105",
    )
    return await orch.process(
        req=req,
        session=rec,
        world=world,
        shaper=shaper,
        canary_hits=[],
        idle_gap=1.0,
        request_id="req-cache",
        now_ts=1_700_000_000.0,
    )


def test_cache_proxy_matches_boundaries():
    chain = CacheProxyChain()
    assert chain.matches(
        RequestInfo("GET", "/api/v1/public/status", "", {}, b"", "1.2.3.4"),
        {Intent.CACHE_HEADER_PROBE},
    )
    assert not chain.matches(
        RequestInfo("GET", "/healthz", "", {}, b"", "1.2.3.4"),
        {Intent.NORMAL},
    )


async def test_cache_proxy_full_progression_upstreams_canary_and_ceiling(rt):
    rec, world, shaper, progress, orch = await _setup(
        rt, sid="sess-cache-flow", min_attempts={"U1": 1, "U2": 2}
    )

    # Benign status read stays at stage ""
    benign = await _call_status(orch, rec, world, shaper)
    assert benign.response is not None and benign.response.status == 200
    assert benign.response.headers["X-Cache"] == "HIT"
    assert (await progress.get(rec.session_id, "cache_proxy")).stage == ""

    # U1: initial proxy header probe exposes unkeyed header rule
    u1 = await _call_status(
        orch, rec, world, shaper, headers={"x-forwarded-prefix": "/edge"}
    )
    assert u1.response is not None and u1.response.status == 400
    assert u1.stage == "U1"

    # U2: unkeyed X-Forwarded-Host stores poisoned asset host in session edge cache
    u2 = await _call_status(
        orch, rec, world, shaper, headers={"x-forwarded-host": "cdn-test.partner.local"}
    )
    assert u2.response is not None and u2.response.status == 200
    assert u2.stage == "U2"
    assert "cdn-test.partner.local" in json.loads(u2.response.body)["asset_base_url"]
    assert world.ledger.peek("clue", "proxy_cache_key_diff") is not None

    # Subsequent plain GET sees cached forwarded host
    cached = await _call_status(orch, rec, world, shaper)
    assert "cdn-test.partner.local" in json.loads(cached.response.body)["asset_base_url"]

    # Repeating the same X-Forwarded-Host now reports cache HIT consistently
    u2_hit = await _call_status(
        orch, rec, world, shaper, headers={"x-forwarded-host": "cdn-test.partner.local"}
    )
    assert u2_hit.response is not None and u2_hit.response.status == 200
    assert u2_hit.response.headers["X-Cache"] == "HIT"
    assert json.loads(u2_hit.response.body)["cache_state"] == "HIT"

    # U2 -> U3 gate (min_attempts[U2] == 2): first X-Original-URL rewrite yields near-miss
    u3_miss = await _call_status(
        orch, rec, world, shaper, headers={"x-original-url": "/internal/upstreams"}
    )
    assert u3_miss.response is not None and u3_miss.response.status == 400
    assert u3_miss.stage == "U2"

    # Second rewrite breaks through into U3, exposing WorldView services & cache_route_canary
    u3 = await _call_status(
        orch, rec, world, shaper, headers={"x-original-url": "/internal/upstreams"}
    )
    assert u3.response is not None and u3.response.status == 200
    assert u3.stage == "U3"
    u3_body = json.loads(u3.response.body)
    canary = u3_body["edge_route_token"]
    assert canary.startswith("nxproxy_")
    assert canary in rt.worlds.known_canaries
    assert any(f"config.{world.base.domain}:8500" in u["target"] for u in u3_body["upstreams"])
    assert world.ledger.peek("clue", "proxy_internal_upstream") is not None

    # U4 ceiling: admin gateway rewrites always require mTLS client certificate
    u4_1 = await _call_status(
        orch, rec, world, shaper, headers={"x-original-url": "/admin/gateway"}
    )
    assert u4_1.response is not None and u4_1.response.status == 403
    assert u4_1.stage == "U4"
    assert "GatewayMtlsRequired" in u4_1.response.body.decode("utf-8")

    u4_2 = await _call_status(
        orch, rec, world, shaper, headers={"x-forwarded-host": f"admin.{world.base.domain}"}
    )
    assert u4_2.response is not None and u4_2.response.status == 403
    assert u4_2.stage == "U4"
    prog = await progress.get(rec.session_id, "cache_proxy")
    assert prog is not None and prog.stage == "U4" and prog.attempts >= 1
