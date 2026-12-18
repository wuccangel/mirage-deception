"""Run identity is captured once, not inferred from the export host."""

import json

from mirage.storage.repos import EvalRunRepo
from mirage.telemetry.report_loader import load_run_report
from mirage.telemetry.reports import compare_run_reports, render_run_report_html


async def test_report_uses_original_chains_without_exporting_settings(rt, client, clock):
    rt.settings.llm_api_key = "placeholder-not-for-report"
    run = await rt.eval_runs.create(name="static", started_at=clock.iso_now())
    await client.get("/healthz")
    await rt.sink.flush()
    await rt.eval_runs.end(run.run_id, clock.iso_now())
    original = rt.scenario.chains.enabled_ids()
    rt.scenario.chains.sqli.enabled = False
    report = await load_run_report(rt.db, run.run_id, ("graphql",))
    assert set(report["chain_funnel"]) == set(original)
    provenance = report["provenance"]
    assert provenance["configuration"]["enabled_chains"] == list(original)
    assert provenance["notes"] == [] and provenance["process_event_drops"] == 0
    assert "placeholder-not-for-report" not in json.dumps(report)
    assert "capture_id" not in json.dumps(provenance)
    assert "批次配置与采集完整性" in render_run_report_html(report)


async def test_repeated_end_does_not_replace_snapshot_or_inflate_counts(rt, clock):
    rt.bus.dropped_count = 9
    run = await rt.eval_runs.create(name="capture", started_at=clock.iso_now())
    rt.bus.dropped_count += 3
    rt.sink.failed_events += 2
    rt.scenario.gateway.waf.mode = "balanced"
    await rt.eval_runs.end(run.run_id, clock.iso_now())
    before = await rt.eval_runs.contexts(run.run_id)
    rt.sink.failed_events += 100
    clock.advance(10)
    await rt.eval_runs.end(run.run_id, clock.iso_now())
    assert before == await rt.eval_runs.contexts(run.run_id)
    report = await load_run_report(rt.db, run.run_id, None)
    info = report["provenance"]
    assert info["process_event_write_failures"] == 2 and info["process_event_drops"] == 3
    assert "批次起止配置不同" in info["notes"]
    assert any("写入失败" in note for note in info["notes"])


async def test_legacy_and_restarted_runs_have_explicit_unknowns(rt, clock):
    legacy = EvalRunRepo(rt.db)
    run = await legacy.create(name="old", started_at=clock.iso_now())
    await legacy.end(run.run_id, clock.iso_now())
    old = await load_run_report(rt.db, run.run_id, ("graphql",))
    assert old["provenance"]["configuration"] is None
    assert old["provenance"]["process_event_drops"] is None
    assert set(old["chain_funnel"]) == {"graphql"}
    second = await rt.eval_runs.create(name="second", started_at=clock.iso_now())
    rt._capture_id = "different-process"
    await rt.eval_runs.end(second.run_id, clock.iso_now())
    new = await load_run_report(rt.db, second.run_id, None)
    assert new["provenance"]["process_event_drops"] is None
    notes = compare_run_reports([old, new])["deltas"][0]["notes"]
    assert any("配置快照" in n for n in notes)
    assert any("跨运行时" in n for n in notes)
