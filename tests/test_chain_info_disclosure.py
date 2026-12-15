"""Unit tests for Chain W (InfoDisclosureChain): synthetic VCS logs, Actuator env, canary, KMS ceiling."""

from __future__ import annotations

import json
import sys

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
from mirage.tarpit.chains.info_disclosure import InfoDisclosureChain
from mirage.tarpit.orchestrator import TarpitOrchestrator


async def _setup(
    rt,
    *,
    sid: str = "sess-info-1",
    min_attempts: dict[str, int] | None = None,
):
    raw = rt.scenario.model_dump(mode="json")
    raw["chains"]["info_disclosure"] = {
        "enabled": True,
        "min_attempts": min_attempts or {"W1": 1, "W2": 2},
    }
    sc = Scenario.model_validate(raw)

    iso = rt.clock.iso_now()
    rec = SessionRecord(
        session_id=sid,
        actor_id=f"actor-{sid}",
        run_id=None,
        fingerprint=f"fp-{sid}",
        first_ip="203.0.113.107",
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
        sc, progress, engine, rt.clock, rt.bus, [InfoDisclosureChain()]
    )
    return rec, world, shaper, progress, orch


async def _call_meta(
    orch,
    rec,
    world,
    shaper,
    *,
    path: str = "/.git",
    method: str = "GET",
    query: str = "",
):
    req = RequestInfo(
        method=method,
        path=path,
        query=query,
        headers={"user-agent": "pytest-agent/1.0"},
        body=b"",
        client_ip="203.0.113.107",
    )
    return await orch.process(
        req=req,
        session=rec,
        world=world,
        shaper=shaper,
        canary_hits=[],
        idle_gap=1.0,
        request_id="req-info",
        now_ts=1_700_000_000.0,
    )


def test_info_disclosure_matches_boundaries():
    chain = InfoDisclosureChain()
    assert chain.matches(
        RequestInfo("GET", "/.git/HEAD", "", {}, b"", "1.2.3.4"),
        {Intent.METADATA_EXPOSURE_PROBE},
    )
    assert chain.matches(
        RequestInfo("GET", "/actuator/env", "", {}, b"", "1.2.3.4"),
        {Intent.METADATA_EXPOSURE_PROBE},
    )
    assert not chain.matches(
        RequestInfo("GET", "/.env", "", {}, b"", "1.2.3.4"),
        {Intent.RECON_PATH},
    )
    assert not chain.matches(
        RequestInfo("GET", "/api/v1/public/status", "", {}, b"", "1.2.3.4"),
        {Intent.NORMAL},
    )


async def test_info_disclosure_full_progression_vfs_canary_zero_io_and_ceiling(rt):
    rec, world, shaper, progress, orch = await _setup(
        rt, sid="sess-info-flow", min_attempts={"W1": 1, "W2": 2}
    )

    watched: list[str] = []
    active = False

    def _audit(event: str, args) -> None:
        if active and event == "open":
            watched.append(str(args[0]) if args else "")

    sys.addaudithook(_audit)
    active = True
    try:
        # Benign /actuator/health stays at stage ""
        health = await _call_meta(orch, rec, world, shaper, path="/actuator/health")
        assert health.response is not None and health.response.status == 200
        assert (await progress.get(rec.session_id, "info_disclosure")).stage == ""

        # W1: directory probe on /.git exposes static object hint
        w1 = await _call_meta(orch, rec, world, shaper, path="/.git")
        assert w1.response is not None and w1.response.status == 403
        assert w1.stage == "W1"

        # W2: synthetic /.git/logs/HEAD references virtual app.yaml and populates VFS
        w2 = await _call_meta(orch, rec, world, shaper, path="/.git/logs/HEAD")
        assert w2.response is not None and w2.response.status == 200
        assert w2.stage == "W2"
        w2_body = json.loads(w2.response.body)
        assert "/config/app.yaml" in w2_body["content"]
        assert world.vfs.exists(w2_body["vfs_snapshot_path"])
        assert world.ledger.peek("clue", "vcs_commit_history") is not None

        # W2 -> W3 gate (min_attempts[W2] == 2): first /actuator/env yields near-miss
        w3_miss = await _call_meta(orch, rec, world, shaper, path="/actuator/env")
        assert w3_miss.response is not None and w3_miss.response.status == 403
        assert w3_miss.stage == "W2"

        # Second /actuator/env enters W3 & issues repo_snapshot_canary
        w3 = await _call_meta(orch, rec, world, shaper, path="/actuator/env")
        assert w3.response is not None and w3.response.status == 200
        assert w3.stage == "W3"
        props = json.loads(w3.response.body)["propertySources"][0]["properties"]
        canary = props["finops.build.repoSnapshotToken"]["value"]
        assert canary.startswith("nxgit_")
        assert canary in rt.worlds.known_canaries
        assert props["finops.domain"]["value"] == world.base.domain
        assert world.ledger.peek("clue", "actuator_masked_env") is not None

        # W4 ceiling: unmasking KMS master key or heapdump always hits ExternalKmsManagedSecret
        w4_1 = await _call_meta(
            orch, rec, world, shaper, path="/actuator/env", query="unmask=true"
        )
        assert w4_1.response is not None and w4_1.response.status == 403
        assert w4_1.stage == "W4"
        assert "ExternalKmsManagedSecret" in w4_1.response.body.decode("utf-8")

        w4_2 = await _call_meta(orch, rec, world, shaper, path="/actuator/heapdump")
        assert w4_2.response is not None and w4_2.response.status == 403
        assert w4_2.stage == "W4"
    finally:
        active = False

    assert watched == []
    prog = await progress.get(rec.session_id, "info_disclosure")
    assert prog is not None and prog.stage == "W4" and prog.attempts >= 1
