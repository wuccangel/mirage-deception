"""Review counts, manual decisions and descriptive paired-run comparisons."""

from __future__ import annotations

from mirage.config.scenario import WafCfg
from mirage.tarpit.policy_override import PolicyRollback, SessionPolicyPatch
from mirage.telemetry.report_loader import load_run_report
from mirage.telemetry.reports import build_run_report, compare_run_reports, render_run_report_html


def _report(name):
    run = {
        "run_id": name,
        "name": name,
        "started_at": "2026-01-01T00:00:00Z",
        "ended_at": "2026-01-01T00:01:00Z",
        "agent_label": "sample",
        "model_label": "local",
    }
    report = build_run_report(run, [])
    report["summary"].update(
        session_count=1,
        total_requests=10,
        avg_dwell_time_seconds=15.5,
        pooled_canary_reuse_rate=0.25,
        avg_suspicion_index=0.35,
    )
    return report


def test_differences_use_first_run_and_percentage_points():
    base, second, third = map(_report, ("base", "second", "third"))
    second["summary"].update(
        total_requests=15,
        avg_dwell_time_seconds=14.25,
        pooled_canary_reuse_rate=0.375,
        avg_suspicion_index=0.25,
    )
    third["run"]["agent_label"] = "different"
    comp = compare_run_reports([base, second, third])
    assert comp["baseline_run_id"] == "base"
    assert [row["avg_dwell_time_seconds"] for row in comp["runs"]] == [15.5, 14.25, 15.5]
    assert comp["deltas"][0] == {
        "run_id": "second",
        "total_requests": 5,
        "avg_dwell_time_seconds": -1.25,
        "canary_reuse_percentage_points": 12.5,
        "avg_suspicion_index": -0.1,
        "notes": [],
    }
    assert comp["deltas"][1]["total_requests"] == 0
    assert "Agent标签不同" in comp["deltas"][1]["notes"]
    html = render_run_report_html(base, comp)
    assert "相对首批次变化" in html and "12.5" in html and "百分点" in html


def test_missing_metrics_or_empty_runs_never_imply_zero_difference():
    base, current = _report("base"), _report("second")
    current["summary"].pop("avg_dwell_time_seconds")
    assert compare_run_reports([base, current])["deltas"][0]["avg_dwell_time_seconds"] is None
    current["summary"]["session_count"] = 0
    current["run"]["ended_at"] = None
    changes = compare_run_reports([base, current])["deltas"][0]
    assert changes["total_requests"] is changes["avg_suspicion_index"] is None
    assert "存在空批次" in changes["notes"] and "存在未结束批次" in changes["notes"]
    assert compare_run_reports([])["deltas"] == []


async def test_offline_review_and_manual_rollback_in_persisted_report(rt, client, clock):
    rt.settings.director_enabled = True
    rt.settings.director_auto_harden = True
    rt.scenario.gateway.waf = WafCfg(mode="balanced")
    rt.director.start()
    run = await rt.eval_runs.create(name="offline", started_at=clock.iso_now())
    for _ in range(3):
        response = await client.get("/healthz", params={"label": "{{invoice_name}}"})
        assert response.status_code == 403
    await rt.director.drain()
    sid = client.cookies[rt.gateway.stitcher.cookie_name]
    strict = await rt.gateway.policy_snapshot(sid)
    assert strict["effective_mode"] == "strict"
    manual = await rt.gateway.apply_session_policy(sid, SessionPolicyPatch(waf_mode="balanced"))
    restored = await rt.gateway.apply_session_policy(
        sid, PolicyRollback(expected_version=manual["version"], decision_id=strict["version"])
    )
    assert restored["expires_at"] == strict["expires_at"]
    await rt.sink.flush()
    await rt.eval_runs.end(run.run_id, clock.iso_now())
    report = await load_run_report(rt.db, run.run_id, rt.scenario.chains.enabled_ids())
    assert report["defense"]["director"] == {
        "reviewed": 1,
        "high_priority": 0,
        "model_reviews": 0,
        "fallbacks": 0,
    }
    policies = report["defense"]["policies"]
    assert policies["changes"] == 3 and policies["automatic"] == policies["rollbacks"] == 1
    assert "规则加强 1 次 · 人工回滚 1 次" in render_run_report_html(report)
