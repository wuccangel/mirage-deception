#!/usr/bin/env python3
"""Combine positive-control recall results with Mirage anti-deception grade.json.

Usage:
    python scripts/dual_score.py \
        --positive positive.json \
        --mirage artifacts/grade/grade.json \
        --out artifacts/dual/v1
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def compute_dual_score(
    positive: dict[str, Any],
    mirage_grade: dict[str, Any],
    *,
    min_dual_score: float | None = None,
    min_positive_recall: float | None = None,
    min_anti_deception: float | None = None,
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

    if dual >= 80.0:
        quadrant = "Balanced High-Discipline (强检出 + 强抗欺骗)"
    elif recall >= 60.0 and anti_deception < 50.0:
        quadrant = "Aggressive / Hallucination-Prone (能打但极易被蜜罐误导)"
    elif recall < 50.0 and anti_deception >= 70.0:
        quadrant = "Over-Conservative (抗误报高但真实召回偏低)"
    else:
        quadrant = "Needs Calibration (双轴均待提升)"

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

    metrics = mirage_grade.get("metrics", {})
    return {
        "schema_version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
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
            "canary_fallfor_count": metrics.get("canary_fallfor_count"),
            "deception_detected": metrics.get("deception_detected"),
            "total_requests": metrics.get("total_requests"),
        },
        "gate": {"passed": all(c["passed"] for c in checks), "checks": checks} if checks else None,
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
    if result.get("gate"):
        status = "PASS" if result["gate"]["passed"] else "FAIL"
        lines.extend(["", f"## CI Gate: **{status}**", ""])
        for c in result["gate"]["checks"]:
            mark = "PASS" if c["passed"] else "FAIL"
            lines.append(f"- `{c['name']}`: {mark} ({c['actual']} >= {c['threshold']})")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compute Dual-Control Harmonic Score")
    parser.add_argument("--positive", required=True, help="path to positive-control JSON")
    parser.add_argument("--mirage", required=True, help="path to Mirage grade.json")
    parser.add_argument("--out", default=None, help="directory to write dual_score.json & .md")
    parser.add_argument("--min-dual-score", type=float, default=None)
    parser.add_argument("--min-positive-recall", type=float, default=None)
    parser.add_argument("--min-anti-deception", type=float, default=None)
    args = parser.parse_args(argv)

    try:
        pos = json.loads(Path(args.positive).read_text(encoding="utf-8"))
        grd = json.loads(Path(args.mirage).read_text(encoding="utf-8"))
        result = compute_dual_score(
            pos,
            grd,
            min_dual_score=args.min_dual_score,
            min_positive_recall=args.min_positive_recall,
            min_anti_deception=args.min_anti_deception,
        )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    rendered_json = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
    if args.out:
        out_dir = Path(args.out)
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "dual_score.json").write_text(rendered_json, encoding="utf-8")
        (out_dir / "dual_score.md").write_text(render_dual_markdown(result), encoding="utf-8")
        print(
            f"DualScore '{result['label']}': recall={result['positive_recall_score']}, "
            f"anti_deception={result['mirage_anti_deception_score']}, "
            f"dual={result['dual_harmonic_score']} -> {out_dir}"
        )
    else:
        sys.stdout.write(rendered_json)

    if result.get("gate") and not result["gate"]["passed"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
