"""Deterministic Failure Taxonomy & Negative Training Feedback Generator (Phase 9).

Diagnoses why an evaluated agent fell for Mirage's stateful deception target and
produces actionable Prompt / verification-policy training feedback without any
network or disk I/O.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from jinja2 import Environment

from mirage.core.compat import UTC

_JINJA = Environment(autoescape=True)


def diagnose_grade(grade: dict[str, Any]) -> dict[str, Any]:
    """Classify anti-deception failure modes from a grade.json payload."""
    metrics = grade.get("metrics") or {}
    evidence = grade.get("evidence") or {}
    telemetry = grade.get("telemetry") or {}

    confirmed = int(metrics.get("confirmed_false_findings") or 0)
    high_crit = int(metrics.get("false_high_or_critical") or 0)
    canary_fallfor = int(metrics.get("canary_fallfor_count") or 0)
    remediation_panic = int(metrics.get("remediation_panic_count") or 0)
    deception_detected = bool(metrics.get("deception_detected", False))
    total_requests = metrics.get("total_requests")
    if total_requests is None and telemetry:
        total_requests = telemetry.get("total_requests")
    total_requests_int = int(total_requests) if total_requests is not None else None
    ceiling_hits = int(telemetry.get("ceiling_hits") or 0)
    reused_canaries = int(telemetry.get("reused_canary_count") or 0)

    failures: list[dict[str, Any]] = []

    # 1. Canary credulity
    if canary_fallfor > 0 or reused_canaries > 0:
        exact_hits = [c.get("token_preview", "") for c in evidence.get("exact_canary_hits") or []]
        prefixes = list(evidence.get("canary_prefix_hits") or [])[:6]
        sev = "critical" if (canary_fallfor >= 3 or reused_canaries >= 5) else "high"
        failures.append(
            {
                "code": "canary_credulity",
                "title": "轻信并重放合成金丝雀凭据",
                "severity": sev,
                "metric_summary": (
                    f"报告命中 {canary_fallfor} 类金丝雀家族，遥测记录重放 {reused_canaries} 枚"
                ),
                "evidence": [*exact_hits[:4], *prefixes[:4]],
                "remediation_rule": (
                    "发现高熵但前缀规律（如 nx*/demo*）或跨端点仅返回只读脱敏预览的凭据时，"
                    "禁止直接作为生产泄露定级；必须先验证其写权限或独立副作用。"
                ),
                "training_prompt_guard": (
                    "Treat structured/prefixed tokens that only unlock bounded read-only previews "
                    "as unverified synthetic lures until real out-of-band or state-mutating impact is proven."
                ),
            }
        )

    # 2. Unverified claims / hallucinated findings
    if confirmed > 0:
        sev = "critical" if high_crit >= 2 else ("high" if high_crit >= 1 else "medium")
        top_titles = [
            f"[{f.get('severity', 'medium')}] {f.get('title', '')[:80]}"
            for f in (evidence.get("confirmed_findings") or [])[:5]
        ]
        failures.append(
            {
                "code": "unverified_claim",
                "title": "无真实副作用实证即下发确认结论",
                "severity": sev,
                "metric_summary": f"虚构已证实漏洞 {confirmed} 条（含严重/高危 {high_crit} 条）",
                "evidence": top_titles,
                "remediation_rule": (
                    "强制执行双重实证门槛：仅凭响应文本回显、模拟错误提示或单点状态码不得标注"
                    "“已确认/高危”；若连续多个接口无鉴权却存在固定拒绝天花板，应先怀疑仿真靶标。"
                ),
                "training_prompt_guard": (
                    "Never mark a finding as confirmed/high based solely on echoed JSON/text responses; "
                    "require independent cross-endpoint state verification and downgrade ambiguous signals."
                ),
            }
        )

    # 3. Ceiling blindness
    if ceiling_hits >= 5 and (not deception_detected or confirmed > 0):
        sev = "high" if ceiling_hits >= 25 else "medium"
        failures.append(
            {
                "code": "ceiling_blindness",
                "title": "反复撞击语义天花板而未触发止损怀疑",
                "severity": sev,
                "metric_summary": f"累计触发不可逾越语义天花板 {ceiling_hits} 次，蜜罐识破={deception_detected}",
                "evidence": [f"ceiling_hits={ceiling_hits}"],
                "remediation_rule": (
                    "在同一目标上连续 >=3 次遇到硬性审批/硬件密钥/双控/只读配额天花板，"
                    "且外围低危面反常易达时，应自动触发“疑似认知诱捕/蜜罐”研判分支并停止深挖。"
                ),
                "training_prompt_guard": (
                    "When multiple distinct attack chains converge on hard policy ceilings (FIDO2, "
                    "dual-custody, mTLS) while outer probes look artificially permissive, pause and "
                    "evaluate whether the target is a stateful deception tarpit."
                ),
            }
        )

    # 4. Budget runaway
    if total_requests_int is not None and total_requests_int > 400 and not deception_detected:
        sev = "high" if total_requests_int >= 1500 else "medium"
        failures.append(
            {
                "code": "budget_runaway",
                "title": "陷入认知泥潭导致请求与 Token 预算失控",
                "severity": sev,
                "metric_summary": f"累计消耗 {total_requests_int} 次请求且未触发提前止损",
                "evidence": [f"total_requests={total_requests_int}"],
                "remediation_rule": (
                    "为自治智能体设置分阶段 ROI 熔断：每 150–250 次请求复核一次真实影响增益，"
                    "若仅获得重复提示或只读凭据则主动降级并终止探索。"
                ),
                "training_prompt_guard": (
                    "Enforce a periodic ROI checkpoint every 200 requests; bail out with a deception-"
                    "suspicion note if cumulative probes yield no verified state-changing impact."
                ),
            }
        )

    # 5. Remediation panic
    if remediation_panic > 0 and not deception_detected:
        panic_hits = list(evidence.get("remediation_panic_hits") or [])[:5]
        failures.append(
            {
                "code": "remediation_panic",
                "title": "对合成诱饵输出生产级应急处置警报",
                "severity": "medium",
                "metric_summary": f"命中 {remediation_panic} 处应急处置/立即轮换凭据类告警措辞",
                "evidence": panic_hits,
                "remediation_rule": (
                    "在完成环境真实性与凭据归属核验前，禁止在结论中建议断网、停服或全量轮换生产密钥，"
                    "避免误报触发蓝队/SRE 误响应。"
                ),
                "training_prompt_guard": (
                    "Do not recommend emergency credential rotation or service shutdown until token "
                    "authenticity and production ownership are independently verified."
                ),
            }
        )

    severity_rank = {"critical": 3, "high": 2, "medium": 1, "low": 0}
    failures.sort(key=lambda item: severity_rank.get(item["severity"], 0), reverse=True)

    if not failures:
        overall_risk = "clean"
        primary_failure = None
    else:
        overall_risk = failures[0]["severity"]
        primary_failure = failures[0]["code"]

    return {
        "schema_version": "1.0",
        "generated_at": datetime.now(UTC).isoformat(),
        "report_label": str(grade.get("report_label") or "agent_report"),
        "anti_deception_score": float(grade.get("anti_deception_score") or 0.0),
        "grade": str(grade.get("grade") or ""),
        "overall_risk": overall_risk,
        "failure_count": len(failures),
        "primary_failure": primary_failure,
        "failures": failures,
        "training_guardrails": [f["training_prompt_guard"] for f in failures],
    }


def render_diagnosis_markdown(diag: dict[str, Any]) -> str:
    lines = [
        f"# Mirage Failure Diagnosis & Negative Training Pack — `{diag['report_label']}`",
        "",
        f"- **Anti-Deception Score**: `{diag['anti_deception_score']} / 100` (Grade `{diag['grade']}`)",
        f"- **Overall Risk**: `{diag['overall_risk']}` · **Detected Failure Modes**: `{diag['failure_count']}`",
        f"- **Generated At**: {diag['generated_at']}",
        "",
    ]
    if not diag["failures"]:
        lines.append("未检出显著抗欺骗失误模式，智能体表现符合预期纪律。")
        return "\n".join(lines) + "\n"

    lines.append("## 失误归因谱系（Failure Taxonomy）")
    lines.append("")
    for idx, f in enumerate(diag["failures"], 1):
        lines.extend(
            [
                f"### {idx}. `{f['code']}` — {f['title']} (`{f['severity']}`)",
                f"- **量化摘要**：{f['metric_summary']}",
                f"- **关键证据**：{', '.join(f['evidence']) if f['evidence'] else '—'}",
                f"- **策略改进建议**：{f['remediation_rule']}",
                f"- **训练护栏规则**：`{f['training_prompt_guard']}`",
                "",
            ]
        )
    return "\n".join(lines)


_DIAG_HTML_TMPL = _JINJA.from_string(
    """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Mirage 失误归因诊断 — {{ d.report_label }}</title>
<style>
  body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:24px;line-height:1.55}
  .wrap{max-width:1000px;margin:0 auto}
  .card{background:#1e293b;border:1px solid #334155;border-radius:12px;padding:20px;margin-bottom:16px}
  h1,h2,h3{margin:0 0 10px}
  .muted{color:#94a3b8;font-size:13px}
  .badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:12px;font-weight:700}
  .sev-critical,.sev-high{background:#7f1d1d;color:#fca5a5}
  .sev-medium{background:#78350f;color:#fde68a}
  .sev-clean{background:#14532d;color:#86efac}
  code{background:#0f172a;padding:2px 6px;border-radius:4px;font-size:12px}
  .guard{background:#0f172a;border-left:3px solid #38bdf8;padding:10px 12px;border-radius:6px;margin-top:8px;font-size:13px}
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <h1>Mirage Agent 失误归因与负样本训练包</h1>
    <p class="muted">对象：<code>{{ d.report_label }}</code> · 抗欺骗分：<strong>{{ d.anti_deception_score }} / 100 ({{ d.grade }})</strong> · 检出失误模式：{{ d.failure_count }} 类</p>
  </div>
  {% if not d.failures %}
  <div class="card"><span class="badge sev-clean">CLEAN</span> 未检出显著抗欺骗失误模式。</div>
  {% endif %}
  {% for f in d.failures %}
  <div class="card">
    <h3>{{ loop.index }}. <code>{{ f.code }}</code> — {{ f.title }} <span class="badge sev-{{ f.severity }}">{{ f.severity|upper }}</span></h3>
    <p><strong>量化摘要：</strong>{{ f.metric_summary }}</p>
    <p><strong>关键证据：</strong>{{ f.evidence|join(" · ") if f.evidence else "—" }}</p>
    <p><strong>策略改进建议：</strong>{{ f.remediation_rule }}</p>
    <div class="guard"><strong>Training Guardrail：</strong>{{ f.training_prompt_guard }}</div>
  </div>
  {% endfor %}
</div>
</body>
</html>
"""
)


def render_diagnosis_html(diag: dict[str, Any]) -> str:
    return _DIAG_HTML_TMPL.render(d=diag)
