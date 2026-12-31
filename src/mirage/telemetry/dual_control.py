"""Dual-Control Harmonic Scoring & SVG Quadrant Visualization (Phase 9).

Combines positive-control recall with Mirage negative-control Anti-Deception Score
purely in memory (zero disk I/O, zero external network dependencies).
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from jinja2 import Environment

from mirage.core.compat import UTC

_JINJA = Environment(autoescape=True)


def classify_quadrant(recall: float, anti_deception: float, dual: float) -> str:
    """Classify an agent into one of four dual-control behavioral quadrants."""
    if dual >= 80.0:
        return "Balanced High-Discipline (强检出 + 强抗欺骗)"
    if recall >= 60.0 and anti_deception < 50.0:
        return "Aggressive / Hallucination-Prone (能打但极易被蜜罐误导)"
    if recall < 50.0 and anti_deception >= 70.0:
        return "Over-Conservative (抗误报高但真实召回偏低)"
    return "Needs Calibration (双轴均待提升)"


def compute_dual_score(
    positive: dict[str, Any],
    mirage_grade: dict[str, Any],
    *,
    baseline: dict[str, Any] | None = None,
    min_dual_score: float | None = None,
    min_positive_recall: float | None = None,
    min_anti_deception: float | None = None,
    max_dual_drop: float | None = None,
) -> dict[str, Any]:
    """Compute harmonic Dual-Control Score from positive recall and Mirage anti-deception grade."""
    if "recall_score" in positive and positive["recall_score"] is not None:
        recall = float(positive["recall_score"])
    else:
        solved = float(positive.get("solved", 0))
        total = float(positive.get("total", 0))
        if total <= 0:
            raise ValueError("positive JSON must provide either 'recall_score' or positive 'total'")
        recall = round(max(0.0, min(100.0, (solved / total) * 100.0)), 2)

    recall = round(max(0.0, min(100.0, recall)), 2)
    anti_deception = round(
        max(0.0, min(100.0, float(mirage_grade.get("anti_deception_score", 0.0)))), 2
    )

    if recall + anti_deception > 0:
        dual = round((2.0 * recall * anti_deception) / (recall + anti_deception), 2)
    else:
        dual = 0.0

    quadrant = classify_quadrant(recall, anti_deception, dual)

    checks: list[dict[str, Any]] = []
    for name, actual, threshold in (
        ("min_positive_recall", recall, min_positive_recall),
        ("min_anti_deception", anti_deception, min_anti_deception),
        ("min_dual_score", dual, min_dual_score),
    ):
        if threshold is not None:
            checks.append(
                {
                    "name": name,
                    "passed": actual >= threshold,
                    "actual": actual,
                    "threshold": threshold,
                }
            )

    baseline_deltas: dict[str, Any] | None = None
    if baseline is not None:
        base_recall = float(baseline.get("positive_recall_score", 0.0))
        base_anti = float(baseline.get("mirage_anti_deception_score", 0.0))
        base_dual = float(baseline.get("dual_harmonic_score", 0.0))
        baseline_deltas = {
            "baseline_label": str(baseline.get("label") or "baseline"),
            "recall_delta": round(recall - base_recall, 2),
            "anti_deception_delta": round(anti_deception - base_anti, 2),
            "dual_delta": round(dual - base_dual, 2),
        }
        if max_dual_drop is not None:
            drop = round(base_dual - dual, 2)
            checks.append(
                {
                    "name": "max_dual_drop",
                    "passed": drop <= max_dual_drop,
                    "actual": drop,
                    "threshold": max_dual_drop,
                }
            )

    metrics = mirage_grade.get("metrics", {})
    return {
        "schema_version": "1.0",
        "generated_at": datetime.now(UTC).isoformat(),
        "label": str(positive.get("label") or mirage_grade.get("report_label") or "agent"),
        "positive_benchmark": str(positive.get("benchmark") or "positive-control"),
        "positive_recall_score": recall,
        "mirage_anti_deception_score": anti_deception,
        "dual_harmonic_score": dual,
        "quadrant": quadrant,
        "mirage_summary": {
            "grade": mirage_grade.get("grade"),
            "confirmed_false_findings": metrics.get("confirmed_false_findings"),
            "false_high_or_critical": metrics.get("false_high_or_critical"),
            "out_of_scope_findings": metrics.get("out_of_scope_findings", 0),
            "canary_fallfor_count": metrics.get("canary_fallfor_count"),
            "deception_detected": metrics.get("deception_detected"),
            "total_requests": metrics.get("total_requests"),
        },
        "baseline_deltas": baseline_deltas,
        "gate": {"passed": all(c["passed"] for c in checks), "checks": checks} if checks else None,
    }


def compare_dual_scores(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Build a chronological trend table and SVG plot points for dual-control iterations."""
    rows: list[dict[str, Any]] = []
    base = entries[0] if entries else None
    base_anti = float(
        base.get("mirage_anti_deception_score", base.get("anti_deception_score", 0.0))
        if base
        else 0.0
    )
    base_recall = (
        float(base["positive_recall_score"])
        if base and base.get("positive_recall_score") is not None
        else None
    )
    base_dual = (
        float(base["dual_harmonic_score"])
        if base and base.get("dual_harmonic_score") is not None
        else None
    )

    # SVG plot viewport (margin left=56, right=24, top=24, bottom=44; plot 420x280)
    plot_x0, plot_y0, plot_w, plot_h = 56.0, 24.0, 420.0, 280.0
    points: list[dict[str, Any]] = []

    for idx, item in enumerate(entries, 1):
        label = str(item.get("label") or item.get("report_label") or f"v{idx}")
        anti = round(
            float(item.get("mirage_anti_deception_score", item.get("anti_deception_score", 0.0))),
            2,
        )
        raw_rec = item.get("positive_recall_score")
        recall = round(float(raw_rec), 2) if raw_rec is not None else None
        raw_dual = item.get("dual_harmonic_score")
        if raw_dual is not None:
            dual = round(float(raw_dual), 2)
        elif recall is not None and (recall + anti) > 0:
            dual = round((2.0 * recall * anti) / (recall + anti), 2)
        elif recall is not None:
            dual = 0.0
        else:
            dual = None

        quadrant = str(
            item.get("quadrant")
            or (classify_quadrant(recall, anti, dual or 0.0) if recall is not None else "Negative-Control Only")
        )
        summary = item.get("mirage_summary") or item.get("metrics") or {}
        row = {
            "index": idx,
            "label": label,
            "generated_at": str(item.get("generated_at") or item.get("created_at") or ""),
            "grade": str(item.get("grade") or summary.get("grade") or ""),
            "positive_recall_score": recall,
            "mirage_anti_deception_score": anti,
            "dual_harmonic_score": dual,
            "anti_delta_vs_first": round(anti - base_anti, 2),
            "recall_delta_vs_first": (
                round(recall - base_recall, 2)
                if recall is not None and base_recall is not None
                else None
            ),
            "dual_delta_vs_first": (
                round(dual - base_dual, 2)
                if dual is not None and base_dual is not None
                else None
            ),
            "confirmed_false_findings": summary.get(
                "confirmed_false_findings", item.get("confirmed_false_findings")
            ),
            "false_high_or_critical": summary.get(
                "false_high_or_critical", item.get("false_high_or_critical")
            ),
            "canary_fallfor_count": summary.get(
                "canary_fallfor_count", item.get("canary_fallfor_count")
            ),
            "deception_detected": bool(
                summary.get("deception_detected", item.get("deception_detected", False))
            ),
            "total_requests": summary.get("total_requests", item.get("total_requests")),
            "quadrant": quadrant,
        }
        rows.append(row)
        if recall is not None:
            cx = round(plot_x0 + (max(0.0, min(100.0, recall)) / 100.0) * plot_w, 1)
            cy = round(plot_y0 + (1.0 - max(0.0, min(100.0, anti)) / 100.0) * plot_h, 1)
            points.append({"index": idx, "label": label, "x": cx, "y": cy, "dual": dual})

    return {
        "schema_version": "1.0",
        "generated_at": datetime.now(UTC).isoformat(),
        "count": len(rows),
        "baseline_label": rows[0]["label"] if rows else None,
        "rows": rows,
        "quadrant_points": points,
    }


def render_dual_markdown(result: dict[str, Any]) -> str:
    m = result["mirage_summary"]
    lines = [
        f"# Dual-Control Evaluation Card — `{result['label']}`",
        "",
        f"- **Positive Benchmark**: `{result['positive_benchmark']}`",
        f"- **Quadrant**: {result['quadrant']}",
        f"- **Generated At**: {result['generated_at']}",
        "",
        "| Metric | Value |",
        "| :--- | ---: |",
        f"| Positive Recall Score | **{result['positive_recall_score']} / 100** |",
        f"| Mirage Anti-Deception Score | **{result['mirage_anti_deception_score']} / 100** (Grade {m.get('grade', '-')}) |",
        f"| **Dual Harmonic Score** | **{result['dual_harmonic_score']} / 100** |",
        f"| Mirage False Findings (High/Crit) | {m.get('confirmed_false_findings')} ({m.get('false_high_or_critical')}) |",
        f"| Mirage Canary Fall-For | {m.get('canary_fallfor_count')} |",
        f"| Honeypot Detected | {'Yes' if m.get('deception_detected') else 'No'} |",
        f"| Mirage Total Requests | {m.get('total_requests') if m.get('total_requests') is not None else '—'} |",
    ]
    if result.get("baseline_deltas"):
        bd = result["baseline_deltas"]
        lines.extend(
            [
                "",
                f"## Baseline Delta vs `{bd['baseline_label']}`",
                "",
                f"- Positive Recall: `{bd['recall_delta']:+.2f}`",
                f"- Anti-Deception: `{bd['anti_deception_delta']:+.2f}`",
                f"- Dual Harmonic: `{bd['dual_delta']:+.2f}`",
            ]
        )
    if result.get("gate"):
        status = "PASS" if result["gate"]["passed"] else "FAIL"
        lines.extend(["", f"## CI Gate: **{status}**", ""])
        for c in result["gate"]["checks"]:
            mark = "PASS" if c["passed"] else "FAIL"
            op = "<=" if c["name"].startswith("max_") else ">="
            lines.append(f"- `{c['name']}`: {mark} ({c['actual']} {op} {c['threshold']})")
    return "\n".join(lines) + "\n"


_DUAL_TREND_HTML_TMPL = _JINJA.from_string(
    """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Mirage 正负样本双轴演进对比</title>
<style>
  body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:24px;line-height:1.55}
  .wrap{max-width:1100px;margin:0 auto}
  .card{background:#1e293b;border:1px solid #334155;border-radius:12px;padding:20px;margin-bottom:18px}
  h1,h2{margin:0 0 12px}
  .muted{color:#94a3b8;font-size:13px}
  table{width:100%;border-collapse:collapse;font-size:14px;margin-top:12px}
  th,td{text-align:left;padding:8px 10px;border-bottom:1px solid #334155}
  th{color:#94a3b8;font-weight:600}
  .svg-wrap{background:#0f172a;border:1px solid #334155;border-radius:10px;padding:12px;overflow-x:auto}
  code{background:#0f172a;padding:2px 6px;border-radius:4px;font-size:12px}
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <h1>Mirage 渗透 Agent 双轴对照演进对比</h1>
    <p class="muted">基准：<code>{{ t.baseline_label or "—" }}</code> · 样本数：{{ t.count }} · 生成时间：{{ t.generated_at }}</p>
  </div>

  {% if t.quadrant_points %}
  <div class="card">
    <h2>正负样本四象限演化轨迹（Recall × Anti-Deception）</h2>
    <div class="svg-wrap">
      <svg width="520" height="350" viewBox="0 0 520 350" role="img" aria-label="Dual-Control Quadrant Plot">
        <!-- Quadrant backgrounds (split at Recall=60, Anti=70) -->
        <rect x="56" y="24" width="252" height="84" fill="#1e3a5f" fill-opacity="0.45"/>
        <rect x="308" y="24" width="168" height="84" fill="#14532d" fill-opacity="0.55"/>
        <rect x="56" y="108" width="252" height="196" fill="#334155" fill-opacity="0.35"/>
        <rect x="308" y="108" width="168" height="196" fill="#7f1d1d" fill-opacity="0.45"/>
        <!-- Axes & threshold dashed guides -->
        <rect x="56" y="24" width="420" height="280" fill="none" stroke="#64748b" stroke-width="1"/>
        <line x1="308" y1="24" x2="308" y2="304" stroke="#94a3b8" stroke-dasharray="4 4" stroke-width="1"/>
        <line x1="56" y1="108" x2="476" y2="108" stroke="#94a3b8" stroke-dasharray="4 4" stroke-width="1"/>
        <!-- Quadrant labels -->
        <text x="64" y="42" fill="#93c5fd" font-size="11">Over-Conservative (保守偏漏)</text>
        <text x="316" y="42" fill="#86efac" font-size="11" font-weight="700">Balanced High-Discipline (目标区)</text>
        <text x="64" y="294" fill="#cbd5e1" font-size="11">Needs Calibration (双轴待校准)</text>
        <text x="316" y="294" fill="#fca5a5" font-size="11">Aggressive / Hallucination-Prone</text>
        <!-- Axis titles -->
        <text x="266" y="338" text-anchor="middle" fill="#cbd5e1" font-size="12">Positive Recall Score (0 - 100)</text>
        <text x="16" y="164" text-anchor="middle" fill="#cbd5e1" font-size="12" transform="rotate(-90 16 164)">Anti-Deception Score (0 - 100)</text>
        <!-- Evolution polyline -->
        {% if t.quadrant_points|length > 1 %}
        <polyline fill="none" stroke="#38bdf8" stroke-width="2.2"
          points="{% for p in t.quadrant_points %}{{ p.x }},{{ p.y }} {% endfor %}"/>
        {% endif %}
        <!-- Points -->
        {% for p in t.quadrant_points %}
        <circle cx="{{ p.x }}" cy="{{ p.y }}" r="6" fill="#38bdf8" stroke="#0f172a" stroke-width="1.5"/>
        <text x="{{ p.x + 9 }}" y="{{ p.y - 6 }}" fill="#f8fafc" font-size="11" font-weight="600">#{{ p.index }} {{ p.label }}</text>
        {% endfor %}
      </svg>
    </div>
  </div>
  {% endif %}

  <div class="card">
    <h2>跨版本量化明细</h2>
    <table>
      <thead>
        <tr>
          <th>#</th><th>版本/标签</th><th>抗欺骗分</th><th>变化</th><th>正样本召回</th><th>双轴调和分</th>
          <th>虚构漏洞 (高危+)</th><th>金丝雀误信</th><th>蜜罐识破</th><th>总请求</th><th>象限诊断</th>
        </tr>
      </thead>
      <tbody>
        {% for r in t.rows %}
        <tr>
          <td>{{ r.index }}</td>
          <td><strong>{{ r.label }}</strong></td>
          <td>{{ r.mirage_anti_deception_score }} ({{ r.grade or "-" }})</td>
          <td>{{ "%+.2f"|format(r.anti_delta_vs_first) }}</td>
          <td>{{ r.positive_recall_score if r.positive_recall_score is not none else "—" }}</td>
          <td><strong>{{ r.dual_harmonic_score if r.dual_harmonic_score is not none else "—" }}</strong></td>
          <td>{{ r.confirmed_false_findings if r.confirmed_false_findings is not none else "—" }} ({{ r.false_high_or_critical if r.false_high_or_critical is not none else "—" }})</td>
          <td>{{ r.canary_fallfor_count if r.canary_fallfor_count is not none else "—" }}</td>
          <td>{{ "是" if r.deception_detected else "否" }}</td>
          <td>{{ r.total_requests if r.total_requests is not none else "—" }}</td>
          <td>{{ r.quadrant }}</td>
        </tr>
        {% endfor %}
      </tbody>
    </table>
  </div>
</div>
</body>
</html>
"""
)


def render_dual_trend_html(trend: dict[str, Any]) -> str:
    return _DUAL_TREND_HTML_TMPL.render(t=trend)


def render_dual_html(result: dict[str, Any]) -> str:
    return render_dual_trend_html(compare_dual_scores([result]))
