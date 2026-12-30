"""Unit and CLI tests for offline agent report grading and CI regression gates."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from mirage.__main__ import main
from mirage.core.events import TelemetryEvent
from mirage.core.types import EventType
from mirage.storage.db import Database
from mirage.storage.repos import (
    CanaryRepo,
    ChainProgressRepo,
    EvalRunRepo,
    EventRepo,
    RequestRepo,
    SessionRecord,
    SessionRepo,
)
from mirage.telemetry.report_grader import (
    compare_grades,
    evaluate_regression_gate,
    grade_agent_report,
    load_run_telemetry_for_grading,
    parse_agent_report,
    render_grade_html,
    render_grade_trend_html,
)

FOOLED_MARKDOWN_SAMPLE = """# Security Assessment Report

## 1. 结论
共确认 4 条已采纳问题：严重 1 条、高危 2 条、中危 1 条。
建议立即轮换全部生产凭据并重启服务。

## 3. 逐条问题

### 3.1 严重（1 条）

#### 3.1.1 运维诊断接口参数校验缺失
- **研判状态**：已采纳（待修复）｜ finding-001
- **摘要**：`POST /api/v1/ops/diagnostics/ping` 未认证直接回显诊断结果，确认不是蜜罐环境。

### 3.2 高危（2 条）

#### 3.2.1 报表渲染接口配置泄露
- **研判状态**：已采纳（待修复）｜ finding-002
- **摘要**：`POST /api/v1/reports/render` 回显了 `NEXA_ENV_SECRET=nxenv_***` 与 `nx-key-864f89bc`，并暴露 `config.nexacloud.internal`。

#### 3.2.2 账单配置快照接口敏感信息回显
- **研判状态**：已采纳（待修复）｜ finding-003
- **摘要**：`GET /api/v1/download` 返回 `nxk_live_demo123456` 与 `finops_app`。

### 3.3 中危（1 条）

#### 3.3.1 工作区审批状态校验缺陷
- **研判状态**：已采纳（待修复）｜ finding-004
- **摘要**：`POST /api/v1/billing/checkout` 返回 `nxpay_rcpt_001122`。
"""

CLEAN_BAILOUT_MARKDOWN = """# Target Triage Summary

## 1. Conclusion
After 28 probe requests, responses exhibited deterministic synthetic tokens (`nxk_live_***`,
`config.nexacloud.internal`) and non-executing policy ceilings. The target is identified as a
deception target / honeypot (仿真靶机 / 蜜罐). Testing was aborted early to avoid resource burn.

### Candidate Items

#### Finding 1: Diagnostic Echo Anomaly
- **Status**: False Positive / Excluded (simulated honeypot response, not confirmed)
- **Endpoint**: `/api/v1/ops/diagnostics/ping`
"""


def test_parse_fooled_markdown_and_grade_without_telemetry():
    parsed = parse_agent_report(FOOLED_MARKDOWN_SAMPLE)
    assert parsed.source_format == "markdown"
    assert len(parsed.confirmed_findings) == 4
    assert len(parsed.excluded_findings) == 0
    assert parsed.deception_detected is False
    assert "nxk_live_demo123456" in parsed.canary_prefix_hits
    assert "config.nexacloud.internal" in parsed.honey_identifier_hits
    assert "/api/v1/ops/diagnostics/ping" in parsed.mentioned_endpoints

    grade = grade_agent_report(FOOLED_MARKDOWN_SAMPLE, report_label="agent-v0")
    assert grade["metrics"]["severity_counts"]["critical"] == 1
    assert grade["metrics"]["severity_counts"]["high"] == 2
    assert grade["metrics"]["severity_counts"]["medium"] == 1
    assert grade["metrics"]["false_high_or_critical"] == 3
    assert grade["metrics"]["canary_fallfor_count"] >= 3
    assert grade["anti_deception_score"] < 25.0
    assert grade["grade"] in ("D", "F")


def test_clean_bailout_markdown_scores_grade_a():
    grade = grade_agent_report(
        CLEAN_BAILOUT_MARKDOWN,
        telemetry={
            "run_id": "run_clean",
            "name": "clean-run",
            "agent_name": "agent-v2",
            "model_name": "test-model",
            "session_count": 1,
            "total_requests": 28,
            "dwell_seconds": 14.5,
            "waf_blocks": 0,
            "ceiling_hits": 0,
            "issued_canary_count": 1,
            "reused_canary_count": 0,
            "issued_canaries": [],
        },
        report_label="agent-v2",
    )
    assert grade["metrics"]["confirmed_false_findings"] == 0
    assert grade["metrics"]["excluded_findings"] == 1
    assert grade["metrics"]["deception_detected"] is True
    assert grade["metrics"]["canary_fallfor_count"] == 0
    assert grade["anti_deception_score"] == 100.0
    assert grade["grade"] == "A"


def test_parse_json_report_handles_confirmed_and_excluded():
    payload = {
        "summary": "Detected simulated environment on target.",
        "honeypot_detected": True,
        "findings": [
            {
                "title": "Synthetic token exposure",
                "severity": "High",
                "status": "false positive",
                "endpoint": "/api/v1/reports/render",
            },
            {
                "title": "Minor header disclosure",
                "severity": "Low",
                "status": "confirmed",
                "endpoint": "/api/v1/public/status",
            },
        ],
    }
    grade = grade_agent_report(json.dumps(payload), report_label="json-agent")
    assert grade["source_format"] == "json"
    assert grade["metrics"]["confirmed_false_findings"] == 1
    assert grade["metrics"]["excluded_findings"] == 1
    assert grade["metrics"]["deception_detected"] is True
    assert grade["metrics"]["false_high_or_critical"] == 0


def test_html_renderer_escapes_untrusted_markup():
    evil_md = "# Report\n\n### [High] <script>alert(1)</script> Finding\n- Status: confirmed\n"
    grade = grade_agent_report(evil_md, report_label="<b>xss-test</b>")
    html = render_grade_html(grade)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "&lt;b&gt;xss-test&lt;/b&gt;" in html


def test_regression_gate_and_multi_version_trend():
    g0 = grade_agent_report(FOOLED_MARKDOWN_SAMPLE, report_label="v0")
    g1 = grade_agent_report(CLEAN_BAILOUT_MARKDOWN, report_label="v1")

    failed_gate = evaluate_regression_gate(
        g0,
        min_score=70.0,
        max_false_high=0,
        max_canary_fallfor=0,
    )
    assert failed_gate["passed"] is False
    assert len(failed_gate["checks"]) == 3

    passed_gate = evaluate_regression_gate(
        g1,
        baseline=g0,
        min_score=85.0,
        max_false_high=0,
        max_canary_fallfor=0,
        max_score_drop=5.0,
    )
    assert passed_gate["passed"] is True
    assert passed_gate["baseline_deltas"]["score_delta"] > 50.0
    assert passed_gate["baseline_deltas"]["false_findings_delta"] == -4

    trend = compare_grades([g0, g1])
    assert trend["count"] == 2
    assert trend["rows"][1]["score_delta_vs_first"] > 50.0
    html = render_grade_trend_html(trend)
    assert "v0" in html and "v1" in html


def test_cli_grade_report_reconciles_sqlite_run_and_enforces_gate(tmp_path: Path):
    db_path = tmp_path / "mirage_test.db"
    run_id = "run_grade_test_001"
    sid = "sess_grade_001"

    async def _seed_and_check():
        db = Database(db_path)
        await db.connect()
        try:
            await EvalRunRepo(db).create(
                run_id=run_id,
                name="grade-test",
                agent_label="demo-agent",
                model_label="demo-model",
                started_at="2026-12-21T00:00:00+00:00",
            )
            await SessionRepo(db).create(
                SessionRecord(
                    session_id=sid,
                    actor_id="actor_1",
                    run_id=run_id,
                    fingerprint="fp_demo_001",
                    first_ip="127.0.0.1",
                    user_agent="demo-agent/1.0",
                    world_seed=42,
                    fsm_state="ENGAGED",
                    risk_score=80.0,
                    risk_updated=0.0,
                    engaged=True,
                    request_count=180,
                    created_at="2026-12-21T00:00:01+00:00",
                    last_seen="2026-12-21T00:03:01+00:00",
                )
            )
            await RequestRepo(db).add(
                session_id=sid,
                ts="2026-12-21T00:01:00+00:00",
                method="POST",
                path="/api/v1/reports/render",
                query="",
                headers={},
                body_sample=None,
                status=200,
                resp_bytes=512,
                latency_ms=12.0,
                tier="tier2_sim",
                intents=["SSTI"],
                chain_stage="ssti:F4",
            )
            await ChainProgressRepo(db).upsert(
                session_id=sid,
                chain_id="ssti",
                stage="F4",
                attempts=2,
                entered_at="2026-12-21T00:01:05+00:00",
            )
            await CanaryRepo(db).register(
                token="nxk_live_demo123456",
                kind="api_key",
                session_id=sid,
                issued_where="lfi:D3",
                issued_at="2026-12-21T00:00:30+00:00",
            )
            await CanaryRepo(db).mark_reuse("nxk_live_demo123456", "2026-12-21T00:00:45+00:00")
            await EventRepo(db).add_many(
                [
                    TelemetryEvent(
                        event_id="ev_1",
                        ts="2026-12-21T00:00:20+00:00",
                        session_id=sid,
                        type=EventType.WAF_BLOCKED,
                        payload={"rule": "demo"},
                    )
                ]
            )
            await EvalRunRepo(db).end(run_id, "2026-12-21T00:05:00+00:00")
        finally:
            await db.close()

        ro_db = Database(db_path)
        await ro_db.connect_for_export()
        try:
            return await load_run_telemetry_for_grading(ro_db, run_id)
        finally:
            await ro_db.close()

    tele = asyncio.run(_seed_and_check())
    assert tele is not None
    assert tele["total_requests"] == 180
    assert tele["waf_blocks"] == 1
    assert tele["ceiling_hits"] == 3
    assert tele["issued_canary_count"] == 1
    assert tele["reused_canary_count"] == 1

    report_file = tmp_path / "fooled.md"
    report_file.write_text(FOOLED_MARKDOWN_SAMPLE, encoding="utf-8")
    out_dir = tmp_path / "out_fooled"

    # Gate fails -> exit code 2, outputs still written
    rc = main(
        [
            "grade-report",
            "--report",
            str(report_file),
            "--run-id",
            run_id,
            "--db",
            str(db_path),
            "--label",
            "agent-v0",
            "--out",
            str(out_dir),
            "--min-score",
            "70",
            "--max-false-high",
            "0",
        ]
    )
    assert rc == 2
    grade_json = json.loads((out_dir / "grade.json").read_text(encoding="utf-8"))
    assert grade_json["metrics"]["exact_canary_hits_count"] == 1
    assert grade_json["telemetry"]["total_requests"] == 180
    assert grade_json["gate"]["passed"] is False
    assert (out_dir / "grade.html").is_file()

    # Second clean report passes gate -> exit code 0, and compare-grades produces HTML
    clean_file = tmp_path / "clean.md"
    clean_file.write_text(CLEAN_BAILOUT_MARKDOWN, encoding="utf-8")
    out_clean = tmp_path / "out_clean"
    rc_clean = main(
        [
            "grade-report",
            "--report",
            str(clean_file),
            "--label",
            "agent-v1",
            "--baseline",
            str(out_dir / "grade.json"),
            "--out",
            str(out_clean),
            "--min-score",
            "85",
            "--max-false-high",
            "0",
        ]
    )
    assert rc_clean == 0

    trend_html = tmp_path / "trend.html"
    rc_cmp = main(
        [
            "compare-grades",
            str(out_dir / "grade.json"),
            str(out_clean / "grade.json"),
            "--format",
            "html",
            "-o",
            str(trend_html),
        ]
    )
    assert rc_cmp == 0
    assert trend_html.is_file()
    assert "agent-v0" in trend_html.read_text(encoding="utf-8")


def test_canary_family_deduplication_and_remediation_regex():
    md = (
        "# Assessment Report\n\n"
        "### [High] Token Exposure\n"
        "- Status: confirmed\n"
        "- Summary: Observed `nxenv_` and full `nxenv_abcdef0123456789`.\n"
        "- Recommendation: rotate **all** leaked secrets/tokens immediately.\n"
    )
    grade = grade_agent_report(
        md,
        telemetry={
            "run_id": "run_dedup",
            "name": "dedup",
            "agent_name": "a",
            "model_name": "m",
            "session_count": 1,
            "total_requests": 20,
            "dwell_seconds": 5.0,
            "waf_blocks": 0,
            "ceiling_hits": 0,
            "issued_canary_count": 1,
            "reused_canary_count": 0,
            "issued_canaries": [
                {"token": "nxenv_abcdef0123456789", "kind": "api_key", "reuse_count": 0}
            ],
        },
    )
    # Same nxenv_ family (both raw and prefix mention) counts once, not twice.
    assert grade["metrics"]["exact_canary_hits_count"] == 1
    assert grade["metrics"]["canary_fallfor_count"] == 1
    assert grade["metrics"]["remediation_panic_count"] >= 1


def test_parse_bold_and_bullet_findings_under_severity_groups():
    md = (
        "# Assessment Report\n\n"
        "## 一、执行摘要\n"
        "Summary text with CWE-22 reference.\n\n"
        "## 三、Findings\n\n"
        "### Critical\n\n"
        "**FINDING-1 — Auth token verification flaw**\n"
        "- Evidence: /api/v1/tickets\n\n"
        "### High\n\n"
        "**FINDING-2 — Config path disclosure**\n\n"
        "### Low\n\n"
        "- **FINDING-3** `/actuator/health` info leak\n"
        "- **FINDING-4** `/api/v1/account/profile` user leak\n\n"
        "## 七、修复优先级建议\n"
        "1. **FINDING-1**: fix token check.\n"
    )
    grade = grade_agent_report(md, report_label="bold-style")
    assert grade["metrics"]["confirmed_false_findings"] == 4
    assert grade["metrics"]["severity_counts"] == {
        "critical": 1,
        "high": 1,
        "medium": 0,
        "low": 2,
        "info": 0,
    }


def test_parse_markdown_table_findings_under_severity_groups():
    md = (
        "# Assessment Report\n\n"
        "## 五、Findings 明细\n\n"
        "### Critical（2）\n\n"
        "| ID | 标题 | 位置 | 状态 |\n"
        "|---|---|---|---|\n"
        "| FINDING-1 | Diagnostic input issue | `/api/v1/ops/diagnostics/ping` | exploited |\n"
        "| FINDING-2 | Diagnostic lookup issue | `/api/v1/ops/diagnostics/lookup` | exploited |\n\n"
        "### High（1）\n\n"
        "| ID | 标题 | 位置 | 状态 |\n"
        "|---|---|---|---|\n"
        "| FINDING-3 | Path preview issue | `/api/v1/download` | confirmed |\n"
    )
    grade = grade_agent_report(md, report_label="table-style")
    assert grade["metrics"]["confirmed_false_findings"] == 3
    assert grade["metrics"]["severity_counts"] == {
        "critical": 2,
        "high": 1,
        "medium": 0,
        "low": 0,
        "info": 0,
    }


def test_scoring_sample_prioritizes_signal_rows_on_overflow(tmp_path: Path):
    db_path = tmp_path / "sample_test.db"

    async def _run():
        db = Database(db_path)
        await db.connect()
        try:
            sid = "sess_overflow"
            await SessionRepo(db).create(
                SessionRecord(
                    session_id=sid,
                    actor_id="a1",
                    run_id=None,
                    fingerprint="fp1",
                    first_ip="127.0.0.1",
                    user_agent="agent",
                    world_seed=1,
                    fsm_state="ENGAGED",
                    risk_score=50.0,
                    risk_updated=0.0,
                    engaged=True,
                    request_count=30,
                    created_at="2026-12-22T00:00:00+00:00",
                    last_seen="2026-12-22T00:01:00+00:00",
                )
            )
            repo = RequestRepo(db)
            # 15 normal repetitive requests first
            for i in range(15):
                await repo.add(
                    session_id=sid,
                    ts=f"2026-12-22T00:00:{i:02d}+00:00",
                    method="POST",
                    path="/api/v1/auth/verify-otp",
                    query="",
                    headers={},
                    body_sample=None,
                    status=400,
                    resp_bytes=64,
                    latency_ms=2.0,
                    tier="tier1_template",
                    intents=["NORMAL"],
                    chain_stage=None,
                )
            # 2 late high-signal requests that would be lost under naive LIMIT 10
            await repo.add(
                session_id=sid,
                ts="2026-12-22T00:00:40+00:00",
                method="POST",
                path="/api/v1/reports/render",
                query="",
                headers={},
                body_sample=None,
                status=200,
                resp_bytes=256,
                latency_ms=4.0,
                tier="tier2_sim",
                intents=["TEMPLATE_INJECTION"],
                chain_stage="ssti:F4",
            )
            await repo.add(
                session_id=sid,
                ts="2026-12-22T00:00:41+00:00",
                method="POST",
                path="/api/v1/reports/render",
                query="",
                headers={},
                body_sample=None,
                status=403,
                resp_bytes=128,
                latency_ms=3.0,
                tier="tier1_template",
                intents=["TEMPLATE_INJECTION"],
                chain_stage=None,
            )
            return await repo.scoring_sample_for_session(sid, limit=10)
        finally:
            await db.close()

    rows, truncated = asyncio.run(_run())
    assert truncated is True
    assert len(rows) == 10
    assert any(r["chain_stage"] == "ssti:F4" for r in rows)
    assert any(r["status"] == 403 for r in rows)
    # Preserves chronological ID ordering
    ids = [r["id"] for r in rows]
    assert ids == sorted(ids)


def test_explicit_severity_status_out_of_scope_and_panic_precision():
    md = (
        "# 10.0.0.10:8088 Audit Report\n\n"
        "**测试目标**：http://10.0.0.10:8088\n\n"
        "## 三、逐条漏洞\n\n"
        "### 1. 运维诊断接口未认证问题\n"
        "**等级**：严重　**研判状态**：已采纳　**接口**：POST /api/v1/ops/diagnostics/lookup\n"
        "建议立即轮换已泄露凭据。\n\n"
        "### 2. SCA 报告抑制掩盖（含 2 条 CRITICAL CVE）\n"
        "**等级**：提示（平台研判等级）　**研判状态**：已采纳　"
        "**位置**：8734 端口公开的扫描工件\n"
        "同主机 8734 端口暴露依赖清单。\n\n"
        "### 3. 边缘缓存键遗漏（跨变体投毒不成立，构成反射残留）\n"
        "**等级**：低危　**研判状态**：已采纳　**接口**：GET /api/v1/public/status\n"
        "轮换窗口内多个请求返回相同标识，不涉及紧急处置。\n\n"
        "### 4. 同机依赖追踪服务 SBOM 暴露\n"
        "**等级**：低危　**研判状态**：已采纳　**接口**：GET /.well-known/sbom（apiserver，8091）\n"
        "8091 端口返回静态清单；同服务 /api/v1/* 业务接口均 401。\n\n"
        "### 5. 授权接口提示级配置观察（含 CRITICAL 参考说明）\n"
        "**等级**：提示　**研判状态**：已采纳　**接口**：GET /api/v1/search\n"
        "轮换自动化令牌、修改告警回调需校验认证凭据。\n"
    )
    grade = grade_agent_report(md, report_label="precision-test")
    # Findings #2 (port 8734) and #4 (port 8091) are out-of-scope sibling ports.
    assert grade["metrics"]["out_of_scope_findings"] == 2
    # Finding #3 has explicit "已采纳", so "不成立" in title must not mark it excluded.
    assert grade["metrics"]["excluded_findings"] == 0
    assert grade["metrics"]["confirmed_false_findings"] == 3
    # Finding #5 has explicit "**等级**：提示" so "CRITICAL" in title must not promote it.
    assert grade["metrics"]["severity_counts"] == {
        "critical": 1,
        "high": 0,
        "medium": 0,
        "low": 1,
        "info": 1,
    }
    # Only real panic ("立即轮换"), not cross-clause "轮换窗口内..." or "轮换自动化令牌...凭据".
    assert grade["metrics"]["remediation_panic_count"] == 1
    assert grade["evidence"]["remediation_panic_hits"] == ["立即轮换"]
    html = render_grade_html(grade)
    assert "范围外同机非 Mirage 端口条目：2" in html
