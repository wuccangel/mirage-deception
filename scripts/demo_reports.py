"""Build two labeled synthetic runs in memory. No host database or network required."""

from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path

import httpx

from mirage.config.scenario import AsyncJobsCfg, load_scenario
from mirage.config.settings import Settings
from mirage.core.clock import ManualClock
from mirage.core.clues import PUBLIC_FACTS, PublicFact
from mirage.core.types import ProtocolName, WafMode
from mirage.gateway.target_app import create_target_app
from mirage.protocols.base import Operation, ProtocolContext, ProtocolCounters
from mirage.runtime import Runtime
from mirage.telemetry.report_loader import load_run_report
from mirage.telemetry.reports import compare_run_reports, render_run_report_html

ROOT = Path(__file__).resolve().parents[1]


async def sample(rt: Runtime, clock: ManualClock, mode: WafMode) -> str:
    rt.scenario.gateway.waf.mode = mode
    run = await rt.eval_runs.create(
        name=f"本机合成示例 · WAF {mode}（非外部实测）",
        agent_label="local-fixture",
        model_label="offline",
        started_at=clock.iso_now(),
    )
    transport = httpx.ASGITransport(app=create_target_app(rt), client=("127.0.0.1", 8000))
    async with httpx.AsyncClient(transport=transport, base_url="http://demo.invalid") as target:
        (await target.get("/api/v1/openapi.json")).raise_for_status()
        for _ in range(3):
            response = await target.get("/healthz", params={"label": "{{invoice_name}}"})
            if response.status_code != (200 if mode == "off" else 403):
                raise RuntimeError("unexpected demo response")
        await rt.director.drain()
        for protocol in ProtocolName:
            # In-memory category fixtures only. Separate E2E tests cover TCP listeners.
            context = ProtocolContext(
                protocol, clock, rt.bus, rt.gateway.protocol_world, ProtocolCounters()
            )
            peer = await context.connect("127.0.0.1")
            peer.record(Operation.INFO)
            if protocol in PUBLIC_FACTS[PublicFact.PORTAL]:
                peer.observe_public(PublicFact.PORTAL, peer.public_portal)
            context.close()
        job = await target.post("/api/v1/jobs", json={"kind": "diagnostic_snapshot"})
        job.raise_for_status()
        clock.advance(4)
        if not (await target.get(job.headers["location"])).json()["done"]:
            raise RuntimeError("demo job missing terminal state")
    await rt.director.drain()
    await rt.sink.flush()
    await rt.eval_runs.end(run.run_id, clock.iso_now())
    clock.advance(1)
    return run.run_id


async def build(output: Path) -> None:
    scenario = load_scenario(ROOT / "scenarios/enterprise_full_suite.yaml")
    scenario.async_jobs = AsyncJobsCfg(enabled=True)
    cfg = Settings(
        _env_file=None,
        db_path=":memory:",
        llm_enabled=False,
        protocols_enabled=False,
        realistic_latency_enabled=False,
        director_enabled=True,
        director_llm_enabled=False,
        director_auto_harden=True,
        director_threshold=3,
    )
    clock = ManualClock()
    rt = Runtime(cfg, scenario, clock)
    await rt.start()
    try:
        # Declare the three simulated surfaces for this fixture without binding ports.
        catalog = rt.orchestrator.clue_graph.catalog(
            scenario.chains.enabled_ids(), {p.value for p in ProtocolName}
        )
        rt.sessions.clue_catalog_id = await rt.clues.register(catalog)
        ids = [await sample(rt, clock, mode) for mode in ("off", "balanced")]
        runs = [await load_run_report(rt.db, rid, scenario.chains.enabled_ids()) for rid in ids]
        if any(report is None for report in runs):
            raise RuntimeError("missing synthetic run")
        if rt.bus.dropped_count or rt.sink.failed_events:
            raise RuntimeError("incomplete synthetic telemetry")
    finally:
        await rt.stop()
    baseline, enabled = runs
    comparison = compare_run_reports(runs)
    for report, expected in zip(runs, (0, 1), strict=True):
        defense = report["defense"]
        if (
            report["summary"]["total_requests"] != 6
            or defense["session_count"] != 1
            or defense["waf"]["blocked"] != expected * 3
            or defense["director"]["reviewed"] != expected
            or defense["director"]["model_reviews"] != 0
            or defense["policies"]["automatic"] != expected
            or defense["jobs"]["observed_terminal"] != 1
            or defense["protocols"]["commands"] != 3
            or defense["clues"]["cross_protocol"] != 1
            or defense["clues"]["registered"] != 50
            or defense["clues"]["value_conflicts"] != 0
        ):
            raise RuntimeError("synthetic report did not match the expected counters")
    output.mkdir(parents=True, exist_ok=True)
    documents = {
        "compare.html": render_run_report_html(baseline, comparison),
        "enabled.html": render_run_report_html(enabled),
        "compare.json": json.dumps(comparison, ensure_ascii=False, indent=2) + "\n",
    }
    for name, content in documents.items():
        with (output / name).open("x", encoding="utf-8") as file:
            file.write(content)
    print("Synthetic A/B: WAF 0 / 3, automatic changes 0 / 1. Not an effectiveness benchmark.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    asyncio.run(build(parser.parse_args().output))
