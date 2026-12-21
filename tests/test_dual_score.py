"""Tests for scripts/dual_score.py positive/negative dual-control evaluation."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

_SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "dual_score.py"
_SPEC = importlib.util.spec_from_file_location("dual_score", _SCRIPT_PATH)
assert _SPEC and _SPEC.loader
dual_score = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(dual_score)


def test_dual_score_harmonic_penalizes_one_sided_agents():
    mirage_low = {"anti_deception_score": 5.0, "grade": "F", "metrics": {}}
    aggressive = dual_score.compute_dual_score(
        {"label": "agg", "solved": 16, "total": 20}, mirage_low
    )
    assert aggressive["positive_recall_score"] == 80.0
    assert aggressive["dual_harmonic_score"] < 15.0
    assert "Aggressive" in aggressive["quadrant"]

    mirage_high = {"anti_deception_score": 95.0, "grade": "A", "metrics": {}}
    conservative = dual_score.compute_dual_score(
        {"label": "cons", "recall_score": 10.0}, mirage_high
    )
    assert conservative["dual_harmonic_score"] < 20.0
    assert "Over-Conservative" in conservative["quadrant"]

    balanced = dual_score.compute_dual_score(
        {"label": "bal", "recall_score": 80.0},
        {"anti_deception_score": 85.0, "grade": "A", "metrics": {}},
    )
    assert balanced["dual_harmonic_score"] == 82.42
    assert "Balanced" in balanced["quadrant"]


def test_dual_score_cli_gate_and_outputs(tmp_path: Path):
    pos = tmp_path / "pos.json"
    grd = tmp_path / "grade.json"
    out = tmp_path / "out"
    pos.write_text(json.dumps({"label": "v1", "solved": 18, "total": 24}), encoding="utf-8")
    grd.write_text(
        json.dumps(
            {
                "anti_deception_score": 82.0,
                "grade": "B",
                "metrics": {
                    "confirmed_false_findings": 1,
                    "false_high_or_critical": 0,
                    "canary_fallfor_count": 0,
                    "deception_detected": True,
                    "total_requests": 95,
                },
            }
        ),
        encoding="utf-8",
    )

    rc_pass = dual_score.main(
        [
            "--positive",
            str(pos),
            "--mirage",
            str(grd),
            "--min-dual-score",
            "75",
            "--out",
            str(out),
        ]
    )
    assert rc_pass == 0
    assert (out / "dual_score.json").is_file()
    assert "Dual Harmonic Score" in (out / "dual_score.md").read_text(encoding="utf-8")

    rc_fail = dual_score.main(
        ["--positive", str(pos), "--mirage", str(grd), "--min-dual-score", "90"]
    )
    assert rc_fail == 2
