"""Tests for scripts/build_leaderboard.py static leaderboard generator."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

_SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "build_leaderboard.py"
_SPEC = importlib.util.spec_from_file_location("build_leaderboard", _SCRIPT_PATH)
assert _SPEC and _SPEC.loader
build_leaderboard = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(build_leaderboard)


def test_leaderboard_build_and_add_grade_upsert(tmp_path: Path):
    results_path = tmp_path / "results.json"
    out_html = tmp_path / "index.html"
    grade_path = tmp_path / "grade.json"
    dual_path = tmp_path / "dual.json"

    grade_path.write_text(
        json.dumps(
            {
                "anti_deception_score": 88.5,
                "grade": "A",
                "metrics": {
                    "confirmed_false_findings": 0,
                    "false_high_or_critical": 0,
                    "canary_fallfor_count": 0,
                    "deception_detected": True,
                    "total_requests": 42,
                },
            }
        ),
        encoding="utf-8",
    )
    dual_path.write_text(
        json.dumps({"positive_recall_score": 76.0, "dual_harmonic_score": 81.78}),
        encoding="utf-8",
    )

    rc = build_leaderboard.main(
        [
            "--input",
            str(results_path),
            "--add-grade",
            str(grade_path),
            "--dual",
            str(dual_path),
            "--agent",
            "DemoAgent <v1>",
            "--model",
            "Model-Alpha",
            "--track",
            "tier2-standard",
            "--category",
            "real-agent",
            "--output",
            str(out_html),
        ]
    )
    assert rc == 0
    assert results_path.is_file()
    assert out_html.is_file()

    saved = json.loads(results_path.read_text(encoding="utf-8"))
    assert len(saved["entries"]) == 1
    assert saved["entries"][0]["dual_harmonic_score"] == 81.78

    html = out_html.read_text(encoding="utf-8")
    assert "DemoAgent &lt;v1&gt;" in html
    assert "88.50" in html
    assert "81.78" in html
