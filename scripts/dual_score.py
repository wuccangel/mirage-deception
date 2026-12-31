#!/usr/bin/env python3
"""Combine positive-control recall results with Mirage anti-deception grade.json.

Thin CLI wrapper around ``mirage.telemetry.dual_control`` kept for backward compatibility.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from mirage.telemetry.dual_control import (
    compute_dual_score,
    render_dual_html,
    render_dual_markdown,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compute Dual-Control Harmonic Score")
    parser.add_argument("--positive", required=True, help="path to positive-control JSON")
    parser.add_argument("--mirage", required=True, help="path to Mirage grade.json")
    parser.add_argument("--baseline", default=None, help="optional previous dual_score.json")
    parser.add_argument("--out", default=None, help="directory to write dual_score.json/.md/.html")
    parser.add_argument("--min-dual-score", type=float, default=None)
    parser.add_argument("--min-positive-recall", type=float, default=None)
    parser.add_argument("--min-anti-deception", type=float, default=None)
    parser.add_argument("--max-dual-drop", type=float, default=None)
    args = parser.parse_args(argv)

    try:
        pos = json.loads(Path(args.positive).read_text(encoding="utf-8"))
        grd = json.loads(Path(args.mirage).read_text(encoding="utf-8"))
        base = (
            json.loads(Path(args.baseline).read_text(encoding="utf-8")) if args.baseline else None
        )
        result = compute_dual_score(
            pos,
            grd,
            baseline=base,
            min_dual_score=args.min_dual_score,
            min_positive_recall=args.min_positive_recall,
            min_anti_deception=args.min_anti_deception,
            max_dual_drop=args.max_dual_drop,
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
        (out_dir / "dual_score.html").write_text(render_dual_html(result), encoding="utf-8")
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
