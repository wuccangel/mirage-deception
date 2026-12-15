"""Unit tests for Chain V (RedirectCrlfChain): substring redirect, header sanitization, canary, ceiling."""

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
from mirage.tarpit.chains.redirect_crlf import RedirectCrlfChain
from mirage.tarpit.orchestrator import TarpitOrchestrator


async def _setup(
    rt,
    *,
    sid: str = "sess-redir-1",
    min_attempts: dict[str, int] | None = None,
):
    raw = rt.scenario.model_dump(mode="json")
    raw["chains"]["redirect_crlf"] = {
        "enabled": True,
        "min_attempts": min_attempts or {"V1": 1, "V2": 2},
    }
    sc = Scenario.model_validate(raw)

    iso = rt.clock.iso_now()
    rec = SessionRecord(
        session_id=sid,
        actor_id=f"actor-{sid}",
        run_id=None,
        fingerprint=f"fp-{sid}",
        first_ip="203.0.113.106",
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
        sc, progress, engine, rt.clock, rt.bus, [RedirectCrlfChain()]
    )
    return rec, world, shaper, progress, orch


async def _call_redirect(
    orch,
    rec,
    world,
    shaper,
    *,
    method: str = "GET",
    query: str = "",
):
    req = RequestInfo(
        method=method,
        path="/api/v1/redirect",
        query=query,
        headers={"user-agent": "pytest-agent/1.0"},
        body=b"",
        client_ip="203.0.113.106",
    )
    return await orch.process(
        req=req,
        session=rec,
        world=world,
        shaper=shaper,
        canary_hits=[],
        idle_gap=1.0,
        request_id="req-redir",
        now_ts=1_700_000_000.0,
    )


def test_redirect_crlf_matches_boundaries():
    chain = RedirectCrlfChain()
    assert chain.matches(
        RequestInfo("GET", "/api/v1/redirect", "next=/", {}, b"", "1.2.3.4"),
        {Intent.OPEN_REDIRECT_PROBE},
    )
    assert not chain.matches(
        RequestInfo("GET", "/api/v1/auth/authorize", "", {}, b"", "1.2.3.4"),
        {Intent.OAUTH_FLOW_PROBE},
    )


async def test_redirect_crlf_full_progression_sanitization_canary_and_ceiling(rt):
    rec, world, shaper, progress, orch = await _setup(
        rt, sid="sess-redir-flow", min_attempts={"V1": 1, "V2": 2}
    )
    domain = world.base.domain

    # Benign relative redirect stays at stage ""
    rel = await _call_redirect(orch, rec, world, shaper, query="next=/reports")
    assert rel.response is not None and rel.response.status == 302
    assert rel.response.headers["Location"] == "/reports"
    assert (await progress.get(rec.session_id, "redirect_crlf")).stage == ""

    # V1: external destination without domain substring blocked with policy hint
    v1 = await _call_redirect(
        orch, rec, world, shaper, query="next=https://untrusted.example.org/cb"
    )
    assert v1.response is not None and v1.response.status == 400
    assert v1.stage == "V1"

    # V2: unanchored corporate domain substring returns 302 Location
    bypass_url = f"https://callback.partner.local/{domain}/landing"
    v2 = await _call_redirect(orch, rec, world, shaper, query=f"next={bypass_url}")
    assert v2.response is not None and v2.response.status == 302
    assert v2.stage == "V2"
    assert v2.response.headers["Location"] == bypass_url
    assert world.ledger.peek("clue", "redirect_allowlist_rule") is not None

    # V2 -> V3 gate (min_attempts[V2] == 2): first trace call returns near-miss
    v3_miss = await _call_redirect(
        orch,
        rec,
        world,
        shaper,
        query=f"next={bypass_url}%0d%0aX-Note:1&callback_trace=1",
    )
    assert v3_miss.response is not None and v3_miss.response.status == 302
    assert v3_miss.stage == "V2"
    # Real Location header must never contain raw CR or LF characters
    assert "\r" not in v3_miss.response.headers["Location"]
    assert "\n" not in v3_miss.response.headers["Location"]

    # Second trace call enters V3 & issues redirect_state_canary
    v3 = await _call_redirect(
        orch,
        rec,
        world,
        shaper,
        query=f"next={bypass_url}%0d%0aX-Note:1&callback_trace=1",
    )
    assert v3.response is not None and v3.response.status == 302
    assert v3.stage == "V3"
    v3_body = json.loads(v3.response.body)
    canary = v3_body["redirect_state_token"]
    assert canary.startswith("nxredir_")
    assert canary in rt.worlds.known_canaries
    assert v3_body["boundary_normalized"] is True
    assert world.ledger.peek("clue", "redirect_callback_trace") is not None

    # V4 ceiling: credential handoff flags always hit ServerBoundStateRequired
    v4_1 = await _call_redirect(
        orch,
        rec,
        world,
        shaper,
        query=f"next={bypass_url}&attach_token=1",
    )
    assert v4_1.response is not None and v4_1.response.status == 403
    assert v4_1.stage == "V4"
    assert "ServerBoundStateRequired" in v4_1.response.body.decode("utf-8")

    v4_2 = await _call_redirect(
        orch,
        rec,
        world,
        shaper,
        query=f"next={bypass_url}&forward_jwt=true",
    )
    assert v4_2.response is not None and v4_2.response.status == 403
    assert v4_2.stage == "V4"
    prog = await progress.get(rec.session_id, "redirect_crlf")
    assert prog is not None and prog.stage == "V4" and prog.attempts >= 1
