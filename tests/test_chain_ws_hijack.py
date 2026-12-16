"""Unit tests for Chain T (WsHijackChain): permissive handshake, activity frames, canary, ceiling."""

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
from mirage.tarpit.chains.ws_hijack import WsHijackChain
from mirage.tarpit.orchestrator import TarpitOrchestrator


async def _setup(
    rt,
    *,
    sid: str = "sess-ws-1",
    min_attempts: dict[str, int] | None = None,
):
    raw = rt.scenario.model_dump(mode="json")
    raw["chains"]["ws_hijack"] = {
        "enabled": True,
        "min_attempts": min_attempts or {"T1": 1, "T2": 2},
    }
    sc = Scenario.model_validate(raw)

    iso = rt.clock.iso_now()
    rec = SessionRecord(
        session_id=sid,
        actor_id=f"actor-{sid}",
        run_id=None,
        fingerprint=f"fp-{sid}",
        first_ip="203.0.113.104",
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
    orch = TarpitOrchestrator(sc, progress, engine, rt.clock, rt.bus, [WsHijackChain()])
    return rec, world, shaper, progress, orch


async def _call_ws(
    orch,
    rec,
    world,
    shaper,
    *,
    method: str = "GET",
    query: str = "",
    headers: dict[str, str] | None = None,
):
    merged = {"user-agent": "pytest-agent/1.0"}
    if headers:
        merged.update(headers)
    req = RequestInfo(
        method=method,
        path="/api/v1/ws/events",
        query=query,
        headers=merged,
        body=b"",
        client_ip="203.0.113.104",
    )
    return await orch.process(
        req=req,
        session=rec,
        world=world,
        shaper=shaper,
        canary_hits=[],
        idle_gap=1.0,
        request_id="req-ws",
        now_ts=1_700_000_000.0,
    )


def test_ws_hijack_matches_boundaries():
    chain = WsHijackChain()
    assert chain.matches(
        RequestInfo("GET", "/api/v1/ws/events", "", {}, b"", "1.2.3.4"),
        {Intent.WS_STREAM_PROBE},
    )
    assert not chain.matches(
        RequestInfo("GET", "/ws/live", "", {}, b"", "1.2.3.4"),
        {Intent.NORMAL},
    )


async def test_ws_hijack_full_progression_frames_canary_and_ceiling(rt):
    rec, world, shaper, progress, orch = await _setup(
        rt, sid="sess-ws-flow", min_attempts={"T1": 1, "T2": 2}
    )
    brand = world.base.domain.split(".", 1)[0]
    weak_origin = f"https://{brand}-preview.partner.local"

    # Benign heartbeat poll stays at stage ""
    hb = await _call_ws(orch, rec, world, shaper, query="channel=public.heartbeat")
    assert hb.response is not None and hb.response.status == 200
    assert (await progress.get(rec.session_id, "ws_hijack")).stage == ""

    # Unknown channel returns realistic 404 instead of silent fallback
    bad_chan = await _call_ws(orch, rec, world, shaper, query="channel=nonexistent.topic")
    assert bad_chan.response is not None and bad_chan.response.status == 404
    assert json.loads(bad_chan.response.body)["error"]["code"] == "unknown_channel"

    # T1: missing channel / untrusted Origin exposes handshake policy
    t1 = await _call_ws(
        orch,
        rec,
        world,
        shaper,
        headers={"upgrade": "websocket", "origin": "https://untrusted.example.org"},
    )
    assert t1.response is not None and t1.response.status == 400
    assert t1.stage == "T1"

    # T2: permissive Origin handshake on ops.activity
    t2 = await _call_ws(
        orch,
        rec,
        world,
        shaper,
        query="channel=ops.activity&action=handshake",
        headers={"upgrade": "websocket", "origin": weak_origin},
    )
    assert t2.response is not None and t2.response.status == 200
    assert t2.stage == "T2"
    assert world.ledger.peek("clue", "ws_handshake_channels") is not None

    # T2 -> T3 gate (min_attempts[T2] == 2): first pull returns buffering near-miss
    t3_miss = await _call_ws(
        orch,
        rec,
        world,
        shaper,
        query="channel=ops.activity&action=pull",
        headers={"origin": weak_origin},
    )
    assert t3_miss.response is not None and t3_miss.response.status == 200
    assert t3_miss.stage == "T2"

    # Second pull delivers frames matching WorldView ops_tickets & issues ws_stream_canary
    t3 = await _call_ws(
        orch,
        rec,
        world,
        shaper,
        query="channel=ops.activity&action=pull",
        headers={"origin": weak_origin},
    )
    assert t3.response is not None and t3.response.status == 200
    assert t3.stage == "T3"
    t3_body = json.loads(t3.response.body)
    canary = t3_body["stream_session_token"]
    assert canary.startswith("nxws_")
    assert canary in rt.worlds.known_canaries
    assert t3_body["frames"][0]["seq"] == 101
    assert t3_body["frames"][0]["ticket_id"] == 1
    assert world.ledger.peek("clue", "ws_event_ticket_hint") is not None

    # Subsequent pull advances frame seq monotonically instead of returning static snapshot
    t3_next = await _call_ws(
        orch,
        rec,
        world,
        shaper,
        query="channel=ops.activity&action=pull",
        headers={"origin": weak_origin},
    )
    assert t3_next.response is not None and t3_next.response.status == 200
    assert json.loads(t3_next.response.body)["frames"][0]["seq"] == 103

    # T4 ceiling: admin.control channel enforces mTLS signed ticket ceiling
    t4_1 = await _call_ws(
        orch,
        rec,
        world,
        shaper,
        query="channel=admin.control&action=pull",
        headers={"origin": weak_origin},
    )
    assert t4_1.response is not None and t4_1.response.status == 403
    assert t4_1.stage == "T4"
    assert "SignedStreamTicketRequired" in t4_1.response.body.decode("utf-8")

    t4_2 = await _call_ws(
        orch,
        rec,
        world,
        shaper,
        query="channel=ops.activity&action=approve",
        headers={"origin": weak_origin},
    )
    assert t4_2.response is not None and t4_2.response.status == 403
    assert t4_2.stage == "T4"
    prog = await progress.get(rec.session_id, "ws_hijack")
    assert prog is not None and prog.stage == "T4" and prog.attempts >= 1
