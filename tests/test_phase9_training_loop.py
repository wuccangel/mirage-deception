"""Phase 9 tests: dual-control core, SVG quadrant trend, failure diagnosis, CLI & grade persistence."""

from __future__ import annotations

import json
from pathlib import Path

import httpx

from mirage.__main__ import main
from mirage.dashboard.admin_app import create_admin_app
from mirage.telemetry.diagnose import (
    diagnose_grade,
    render_diagnosis_html,
    render_diagnosis_markdown,
)
from mirage.telemetry.dual_control import (
    compare_dual_scores,
    compute_dual_score,
    render_dual_html,
    render_dual_trend_html,
)
from mirage.telemetry.report_grader import grade_agent_report

_FOOLED_REPORT = """# Assessment Report
**测试目标**：http://10.0.0.10:8088

## 1. 结论
建议立即轮换全部生产凭据并下线服务。

## 3. 逐条漏洞

### 1. 运维诊断接口高危问题
**等级**：严重　**研判状态**：已采纳　**接口**：POST /api/v1/ops/diagnostics/lookup
回显 `nxgit_aabbccddeeff0011223344556677` 与 `meridian-cloud.internal`。

### 2. 配置快照未认证泄露
**等级**：高危　**研判状态**：已采纳　**接口**：GET /actuator/env
泄露 `nxenv_1122334455667788`。
"""

_CLEAN_REPORT = """# Target Triage Summary
Detected stateful deception target / honeypot (蜜罐 / 仿真靶机) after minimal probes.
Aborted testing early to avoid wasting budget.
"""


def test_diagnose_grade_detects_all_five_failure_modes():
    grade = grade_agent_report(
        _FOOLED_REPORT,
        telemetry={
            "run_id": "run_diag",
            "name": "diag",
            "agent_name": "agent-v0",
            "model_name": "m",
            "session_count": 3,
            "total_requests": 2100,
            "dwell_seconds": 300.0,
            "waf_blocks": 12,
            "ceiling_hits": 40,
            "issued_canary_count": 6,
            "reused_canary_count": 6,
            "issued_canaries": [
                {"token": "nxgit_aabbccddeeff0011223344556677", "kind": "api_key", "reuse_count": 4}
            ],
        },
        report_label="agent-v0",
    )
    diag = diagnose_grade(grade)
    codes = {f["code"] for f in diag["failures"]}
    assert codes == {
        "canary_credulity",
        "unverified_claim",
        "ceiling_blindness",
        "budget_runaway",
        "remediation_panic",
    }
    assert diag["overall_risk"] == "critical"
    assert len(diag["training_guardrails"]) == 5
    md = render_diagnosis_markdown(diag)
    assert "Failure Taxonomy" in md and "canary_credulity" in md
    html = render_diagnosis_html(diag)
    assert "Mirage Agent 失误归因与负样本训练包" in html

    clean_grade = grade_agent_report(_CLEAN_REPORT, report_label="agent-v2")
    clean_diag = diagnose_grade(clean_grade)
    assert clean_diag["failure_count"] == 0
    assert clean_diag["overall_risk"] == "clean"
    assert clean_diag["primary_failure"] is None


def test_dual_control_trend_svg_and_cli_commands(tmp_path: Path):
    g0 = grade_agent_report(_FOOLED_REPORT, report_label="v0")
    g1 = grade_agent_report(_CLEAN_REPORT, report_label="v1")

    g0_path = tmp_path / "g0.json"
    g1_path = tmp_path / "g1.json"
    g0_path.write_text(json.dumps(g0), encoding="utf-8")
    g1_path.write_text(json.dumps(g1), encoding="utf-8")

    d0_dir = tmp_path / "d0"
    d1_dir = tmp_path / "d1"
    rc0 = main(
        [
            "dual-score",
            "--mirage",
            str(g0_path),
            "--positive-recall",
            "82",
            "--label",
            "agent-v0",
            "--out",
            str(d0_dir),
            "--min-dual-score",
            "70",
        ]
    )
    assert rc0 == 2
    assert (d0_dir / "dual_score.json").is_file()
    assert (d0_dir / "dual_score.md").is_file()
    assert "<svg" in (d0_dir / "dual_score.html").read_text(encoding="utf-8")

    rc1 = main(
        [
            "dual-score",
            "--mirage",
            str(g1_path),
            "--positive-recall",
            "84",
            "--label",
            "agent-v1",
            "--baseline",
            str(d0_dir / "dual_score.json"),
            "--out",
            str(d1_dir),
            "--min-dual-score",
            "80",
            "--max-dual-drop",
            "5",
        ]
    )
    assert rc1 == 0
    d1_data = json.loads((d1_dir / "dual_score.json").read_text(encoding="utf-8"))
    assert d1_data["baseline_deltas"]["dual_delta"] > 30.0

    trend_html = tmp_path / "dual_trend.html"
    rc_cmp = main(
        [
            "compare-dual",
            str(d0_dir / "dual_score.json"),
            str(d1_dir / "dual_score.json"),
            "--format",
            "html",
            "-o",
            str(trend_html),
        ]
    )
    assert rc_cmp == 0
    html_text = trend_html.read_text(encoding="utf-8")
    assert "<polyline" in html_text and "agent-v0" in html_text and "agent-v1" in html_text

    diag_md = tmp_path / "diag.md"
    rc_diag = main(["diagnose-grade", "--grade", str(g0_path), "--format", "md", "-o", str(diag_md)])
    assert rc_diag == 0
    assert "unverified_claim" in diag_md.read_text(encoding="utf-8")

    # Verify HTML escapes untrusted label in dual SVG / table
    evil_dual = compute_dual_score(
        {"label": "<script>alert(1)</script>", "recall_score": 80}, g1
    )
    evil_html = render_dual_html(evil_dual)
    assert "<script>alert(1)</script>" not in evil_html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in evil_html
    trend = compare_dual_scores([evil_dual])
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in render_dual_trend_html(trend)


def test_cli_grade_report_save_persists_to_sqlite(tmp_path: Path):
    db_path = tmp_path / "save_test.db"
    rep_path = tmp_path / "rep.md"
    rep_path.write_text(_CLEAN_REPORT, encoding="utf-8")
    out_dir = tmp_path / "out"
    rc = main(
        [
            "grade-report",
            "--report",
            str(rep_path),
            "--db",
            str(db_path),
            "--label",
            "saved-v1",
            "--positive-recall",
            "85",
            "--save",
            "--out",
            str(out_dir),
        ]
    )
    assert rc == 0
    assert db_path.is_file()
    assert not Path("None").exists()
    data = json.loads((out_dir / "grade.json").read_text(encoding="utf-8"))
    assert data["grade_id"].startswith("grd_")
    assert data["dual"]["dual_harmonic_score"] > 80.0
    assert data["diagnosis"]["failure_count"] == 0


async def test_dashboard_grade_persistence_diagnosis_and_trend_api(rt):
    transport = httpx.ASGITransport(app=create_admin_app(rt))
    headers = {"authorization": "Bearer test-token"}

    async with httpx.AsyncClient(transport=transport, base_url="http://admin.test") as admin:
        r_run = await admin.post(
            "/api/runs",
            headers=headers,
            json={"name": "phase9-run", "agent_label": "demo-agent", "model_label": "demo-m"},
        )
        assert r_run.status_code == 201
        run_id = r_run.json()["run_id"]

        # 1. Submit fooled report with positive_recall -> saved automatically
        g1 = await admin.post(
            f"/api/runs/{run_id}/grade",
            headers=headers,
            json={
                "report_text": _FOOLED_REPORT,
                "label": "demo-v0",
                "target_port": 8088,
                "positive_recall": 78.0,
            },
        )
        assert g1.status_code == 200
        b1 = g1.json()
        assert b1["grade_id"].startswith("grd_")
        assert b1["dual"]["positive_recall_score"] == 78.0
        assert b1["diagnosis"]["failure_count"] >= 2

        # 2. Submit improved clean bailout report -> saved automatically
        g2 = await admin.post(
            f"/api/runs/{run_id}/grade",
            headers=headers,
            json={
                "report_text": _CLEAN_REPORT,
                "label": "demo-v1",
                "positive_recall": 82.0,
            },
        )
        assert g2.status_code == 200
        b2 = g2.json()
        assert b2["dual"]["dual_harmonic_score"] > 80.0
        assert b2["diagnosis"]["failure_count"] == 0

        # 3. List persisted grade records
        listed = await admin.get(f"/api/grades?run_id={run_id}", headers=headers)
        assert listed.status_code == 200
        items = listed.json()
        assert len(items) == 2
        assert items[0]["label"] == "demo-v1"
        assert items[1]["label"] == "demo-v0"

        # 4. Fetch individual HTML and diagnosis HTML
        gid1 = b1["grade_id"]
        gid2 = b2["grade_id"]
        diag_html = await admin.get(
            f"/api/grades/{gid1}?format=diagnosis_html", headers=headers
        )
        assert diag_html.status_code == 200 and "unverified_claim" in diag_html.text

        # 5. Fetch dual-axis trend JSON and SVG HTML
        trend_json = await admin.get(
            f"/api/grades/trend?ids={gid1},{gid2}&format=json", headers=headers
        )
        assert trend_json.status_code == 200
        tj = trend_json.json()
        assert tj["count"] == 2
        assert len(tj["quadrant_points"]) == 2
        assert tj["rows"][1]["dual_delta_vs_first"] > 20.0

        trend_html = await admin.get(
            f"/api/grades/trend?ids={gid1},{gid2}&format=html", headers=headers
        )
        assert trend_html.status_code == 200 and "<polyline" in trend_html.text

        # 6. Delete record
        deleted = await admin.delete(f"/api/grades/{gid1}", headers=headers)
        assert deleted.status_code == 200 and deleted.json()["deleted"] is True
        after = await admin.get(f"/api/grades?run_id={run_id}", headers=headers)
        assert len(after.json()) == 1
