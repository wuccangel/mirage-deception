"""Defense report contract and backwards-compatible comparison semantics."""

from mirage.storage.run_activity import run_activity_counts
from mirage.telemetry.reports import build_run_report, compare_run_reports, render_run_report_html


def _run(rid):
    return {
        "run_id": rid,
        "name": rid,
        "started_at": "2026-12-03T12:00:00.000+00:00",
        "ended_at": None,
        "agent_label": None,
        "model_label": None,
    }


def _counts():
    return {
        "totals": {
            "sessions": 501,
            "waf_sessions": 2,
            "protocol_sessions": 2,
            "jobs_created": 4,
            "job_changes": 3,
            "jobs_terminal": 1,
            "policy_sessions": 1,
            "policy_resets": 1,
        },
        "waf_rules": {"W202": 1, "W101": 2},
        "waf_modes": {"balanced": 3},
        "protocol.sessions": {"redis": 2, "mq": 1},
        "protocol.connected": {"redis": 3, "mq": 1},
        "protocol.command": {"redis": 6, "mq": 2},
        "protocol.ceiling_hit": {"redis": 1},
        "policy_modes": {"strict": 1, "off": 1},
    }


async def test_empty_db_run_has_explicit_zeroes(rt, clock):
    run = await rt.eval_runs.create(name="empty", started_at=clock.iso_now())
    counts = await run_activity_counts(rt.db, run.run_id)
    data = build_run_report(_run(run.run_id), [], defense_counts=counts)["defense"]
    assert data["session_count"] == 0
    assert data["waf"] == {"affected_sessions": 0, "blocked": 0, "rules": [], "modes": {}}
    assert data["jobs"] == {"created": 0, "observed_transitions": 0, "observed_terminal": 0}
    assert data["policies"]["changes"] == 0
    assert data["protocols"]["commands"] == 0
    assert set(data["protocols"]["by_protocol"]) == {"redis", "memcached", "mq"}


def test_defense_is_separate_from_score_and_distinct_sessions_are_not_summed():
    report = build_run_report(_run("one"), [], defense_counts=_counts())
    assert report["summary"] == build_run_report(_run("one"), [])["summary"]
    data = report["defense"]
    assert data["session_count"] == 501
    assert data["waf"]["blocked"] == 3
    assert data["waf"]["rules"][0] == {"rule": "W101", "blocked": 2}
    assert data["protocols"]["sessions"] == 2
    assert data["protocols"]["commands"] == 8
    assert data["protocols"]["connections"] == 4
    assert data["protocols"]["ceiling_hits"] == 1
    assert data["protocols"]["by_protocol"]["memcached"]["commands"] == 0
    assert data["policies"]["changes"] == 2 and data["policies"]["resets"] == 1
    assert data["jobs"] == {"created": 4, "observed_transitions": 3, "observed_terminal": 1}


def test_legacy_report_in_comparison_is_unavailable_not_zero():
    current = build_run_report(_run("one"), [], defense_counts=_counts())
    legacy = build_run_report(_run("two"), [])
    assert legacy.pop("defense") is None
    comparison = compare_run_reports([current, legacy])
    assert comparison["runs"][0]["defense"] == current["defense"]
    assert comparison["runs"][1]["defense"] is None
    assert comparison["leaders"]["highest_mirage_score_run_id"] == "one"
    html = render_run_report_html(current, comparison=comparison)
    assert "多批次防御活动对比" in html and 'colspan="6">未提供统计' in html
    assert "本报告未提供批次防御统计" in render_run_report_html(legacy)


def test_html_escapes_labels_and_distinguishes_score_scope():
    counts = _counts()
    counts["waf_rules"] = {"<untrusted>": 3}
    report = build_run_report(_run("one"), [], defense_counts=counts)
    html = render_run_report_html(report)
    assert "<untrusted>" not in html and "&lt;untrusted&gt;" in html
    assert "本批次绑定 501 个会话" in html
    assert "已合并前 0 个会话" in html
    assert "协议会话去重后 2 个" in html
    assert "实际观测到 3 次状态变化" in html
