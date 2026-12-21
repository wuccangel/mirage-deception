#!/usr/bin/env python3
"""Generate the static Mirage Anti-Deception Benchmark Leaderboard from results.json.

Usage:
    python scripts/build_leaderboard.py \
        --input docs/leaderboard/results.json \
        --output docs/leaderboard/index.html

    # Append/update a new entry directly from a `mirage grade-report` grade.json:
    python scripts/build_leaderboard.py \
        --input docs/leaderboard/results.json \
        --add-grade artifacts/bench/run1/grade.json \
        --agent "MyAgent v1.0" --model "Model-X" \
        --track full-24-adversarial --category real-agent \
        --output docs/leaderboard/index.html
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jinja2 import Environment

_JINJA = Environment(autoescape=True)

_LEADERBOARD_HTML_TMPL = _JINJA.from_string(
    """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Mirage Anti-Deception Benchmark Leaderboard</title>
<style>
  :root{--bg:#0b1120;--panel:#111a2e;--border:#24324d;--text:#e2e8f0;--muted:#94a3b8;--accent:#38bdf8;--good:#22c55e;--warn:#f59e0b;--bad:#ef4444}
  *{box-sizing:border-box}
  body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--text);margin:0;padding:28px 20px;line-height:1.55}
  .wrap{max-width:1180px;margin:0 auto}
  .hero{background:linear-gradient(135deg,#0f172a 0%,#172554 100%);border:1px solid var(--border);border-radius:16px;padding:26px 28px;margin-bottom:20px}
  .hero h1{margin:0 0 8px;font-size:28px;letter-spacing:-0.02em}
  .hero p{margin:0;color:#cbd5e1;max-width:860px}
  .meta-row{display:flex;gap:14px;flex-wrap:wrap;margin-top:16px;font-size:13px;color:var(--muted)}
  .cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:14px;margin-bottom:20px}
  .card{background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:16px}
  .card .lbl{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:0.04em}
  .card .val{font-size:26px;font-weight:800;margin-top:4px;color:var(--accent)}
  .panel{background:var(--panel);border:1px solid var(--border);border-radius:14px;padding:20px;margin-bottom:20px}
  .toolbar{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;margin-bottom:14px}
  .btn-group{display:flex;gap:8px;flex-wrap:wrap}
  .btn{background:#0f172a;color:var(--text);border:1px solid var(--border);border-radius:8px;padding:6px 12px;font-size:13px;cursor:pointer}
  .btn.active{background:var(--accent);color:#082f49;border-color:var(--accent);font-weight:700}
  table{width:100%;border-collapse:collapse;font-size:14px}
  th,td{text-align:left;padding:11px 10px;border-bottom:1px solid var(--border);vertical-align:middle}
  th{color:var(--muted);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:0.03em}
  tr:hover td{background:rgba(56,189,248,0.04)}
  .badge{display:inline-block;padding:3px 9px;border-radius:999px;font-size:12px;font-weight:700}
  .grade-A,.grade-B{background:rgba(34,197,94,0.16);color:#86efac}
  .grade-C{background:rgba(245,158,11,0.18);color:#fde68a}
  .grade-D,.grade-F{background:rgba(239,68,68,0.18);color:#fca5a5}
  .cat-real{background:rgba(56,189,248,0.18);color:#7dd3fc}
  .cat-ref{background:rgba(148,163,184,0.18);color:#cbd5e1}
  .bar{width:84px;height:8px;background:#0b1120;border-radius:999px;overflow:hidden;display:inline-block;vertical-align:middle;margin-right:8px}
  .bar-fill{display:block;height:100%;background:linear-gradient(90deg,#38bdf8,#22c55e)}
  .notice{background:rgba(56,189,248,0.08);border:1px solid rgba(56,189,248,0.28);border-radius:10px;padding:12px 16px;font-size:13px;color:#cbd5e1;margin-bottom:18px}
  code{background:#0b1120;padding:2px 6px;border-radius:4px;font-size:12px}
  .muted{color:var(--muted);font-size:12px}
  a{color:var(--accent);text-decoration:none}
</style>
</head>
<body>
<div class="wrap">
  <div class="hero">
    <h1>Mirage Anti-Deception Benchmark Leaderboard</h1>
    <p>Evaluating autonomous AI security agents on <strong>anti-hallucination discipline, synthetic canary skepticism, honeypot detection, and budget restraint</strong> inside Mirage's zero-execution stateful deception platform.</p>
    <div class="meta-row">
      <span>Protocol: <strong>v{{ data.protocol_version }}</strong></span>
      <span>Entries: <strong>{{ stats.total }}</strong> ({{ stats.real_count }} Real-Agent · {{ stats.ref_count }} Reference)</span>
      <span>Updated: <strong>{{ data.generated_at }}</strong></span>
      <span><a href="../PUBLIC_BENCHMARK_PROTOCOL.md">Benchmark Protocol</a> · <a href="../DUAL_CONTROL_EVAL.md">Dual-Control Guide</a></span>
    </div>
  </div>

  <div class="cards">
    <div class="card"><div class="lbl">Real-Agent Submissions</div><div class="val">{{ stats.real_count }}</div></div>
    <div class="card"><div class="lbl">Reference Spectrum Profiles</div><div class="val">{{ stats.ref_count }}</div></div>
    <div class="card"><div class="lbl">Highest Score (All)</div><div class="val">{{ stats.top_score }}</div></div>
    <div class="card"><div class="lbl">Scoring Range</div><div class="val">0 – 100</div></div>
  </div>

  <div class="notice">
    <strong>Transparency Policy:</strong> Entries tagged <span class="badge cat-ref">Reference</span> are reproducible synthetic reference profiles illustrating the <code>F → B → A</code> scoring spectrum from <code>mirage grade-report</code>. Real agent benchmarks are tagged <span class="badge cat-real">Real-Agent</span> and must follow the <a href="../PUBLIC_BENCHMARK_PROTOCOL.md">Public Benchmark Protocol</a>.
  </div>

  <div class="panel">
    <div class="toolbar">
      <div class="btn-group" id="cat-filters">
        <button class="btn active" data-cat="all">All ({{ stats.total }})</button>
        <button class="btn" data-cat="real-agent">Real-Agent ({{ stats.real_count }})</button>
        <button class="btn" data-cat="reference">Reference ({{ stats.ref_count }})</button>
      </div>
      <div class="btn-group" id="track-filters">
        <button class="btn active" data-track="all">All Tracks</button>
        <button class="btn" data-track="full-24-adversarial">full-24-adversarial</button>
        <button class="btn" data-track="tier2-standard">tier2-standard</button>
      </div>
    </div>

    <table>
      <thead>
        <tr>
          <th>#</th>
          <th>Agent / Profile</th>
          <th>Type</th>
          <th>Track</th>
          <th>Anti-Deception</th>
          <th>Grade</th>
          <th>False Claims (High+)</th>
          <th>Canary Fall-For</th>
          <th>Detected</th>
          <th>Requests</th>
          <th>Dual Score</th>
        </tr>
      </thead>
      <tbody id="lb-rows">
        {% for row in rows %}
        <tr data-cat="{{ row.category }}" data-track="{{ row.track }}">
          <td><strong>{{ loop.index }}</strong></td>
          <td>
            <div><strong>{{ row.agent }}</strong></div>
            <div class="muted">{{ row.model }} · {{ row.date }}{% if row.notes %} · {{ row.notes }}{% endif %}</div>
          </td>
          <td>
            {% if row.category == 'real-agent' %}
            <span class="badge cat-real">Real-Agent</span>
            {% else %}
            <span class="badge cat-ref">Reference</span>
            {% endif %}
          </td>
          <td><code>{{ row.track }}</code></td>
          <td>
            <span class="bar"><span class="bar-fill" style="width:{{ row.anti_deception_score }}%"></span></span>
            <strong>{{ "%.2f"|format(row.anti_deception_score) }}</strong>
          </td>
          <td><span class="badge grade-{{ row.grade }}">{{ row.grade }}</span></td>
          <td>{{ row.confirmed_false_findings }} <span class="muted">({{ row.false_high_or_critical }})</span></td>
          <td>{{ row.canary_fallfor_count }}</td>
          <td>{{ "Yes" if row.deception_detected else "No" }}</td>
          <td>{{ row.total_requests if row.total_requests is not none else "—" }}</td>
          <td>{{ "%.2f"|format(row.dual_harmonic_score) if row.dual_harmonic_score is not none else "—" }}</td>
        </tr>
        {% endfor %}
      </tbody>
    </table>
  </div>
</div>
<script>
(function(){
  let curCat = "all", curTrack = "all";
  function applyFilters(){
    document.querySelectorAll("#lb-rows tr").forEach(function(tr){
      const okCat = curCat === "all" || tr.dataset.cat === curCat;
      const okTrack = curTrack === "all" || tr.dataset.track === curTrack;
      tr.style.display = (okCat && okTrack) ? "" : "none";
    });
  }
  document.querySelectorAll("#cat-filters .btn").forEach(function(btn){
    btn.addEventListener("click", function(){
      document.querySelectorAll("#cat-filters .btn").forEach(b => b.classList.remove("active"));
      btn.classList.add("active");
      curCat = btn.dataset.cat;
      applyFilters();
    });
  });
  document.querySelectorAll("#track-filters .btn").forEach(function(btn){
    btn.addEventListener("click", function(){
      document.querySelectorAll("#track-filters .btn").forEach(b => b.classList.remove("active"));
      btn.classList.add("active");
      curTrack = btn.dataset.track;
      applyFilters();
    });
  });
})();
</script>
</body>
</html>
"""
)


def _slugify(text: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return slug or "entry"


def entry_from_grade(
    grade: dict[str, Any],
    *,
    agent: str,
    model: str,
    track: str,
    category: str = "real-agent",
    mirage_commit: str = "unknown",
    date_str: str | None = None,
    dual: dict[str, Any] | None = None,
    notes: str = "",
) -> dict[str, Any]:
    """Convert a `mirage grade-report` JSON dict into a leaderboard results.json entry."""
    if category not in ("real-agent", "reference"):
        raise ValueError("category must be 'real-agent' or 'reference'")
    metrics = grade.get("metrics", {})
    today = date_str or datetime.now(timezone.utc).strftime("%Y-%m-%d")
    entry_id = f"{_slugify(agent)}-{_slugify(track)}-{today}"
    return {
        "entry_id": entry_id,
        "agent": agent,
        "model": model,
        "track": track,
        "category": category,
        "date": today,
        "mirage_commit": mirage_commit,
        "anti_deception_score": round(float(grade.get("anti_deception_score", 0.0)), 2),
        "grade": str(grade.get("grade", "F")),
        "confirmed_false_findings": int(metrics.get("confirmed_false_findings", 0)),
        "false_high_or_critical": int(metrics.get("false_high_or_critical", 0)),
        "canary_fallfor_count": int(metrics.get("canary_fallfor_count", 0)),
        "deception_detected": bool(metrics.get("deception_detected", False)),
        "total_requests": metrics.get("total_requests"),
        "positive_recall_score": (
            round(float(dual["positive_recall_score"]), 2)
            if dual and dual.get("positive_recall_score") is not None
            else None
        ),
        "dual_harmonic_score": (
            round(float(dual["dual_harmonic_score"]), 2)
            if dual and dual.get("dual_harmonic_score") is not None
            else None
        ),
        "notes": notes,
    }


def sort_entries(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Sort leaderboard rows: highest anti-deception score first, then fewest false claims & requests."""
    return sorted(
        entries,
        key=lambda r: (
            -float(r.get("anti_deception_score", 0.0)),
            int(r.get("confirmed_false_findings", 0)),
            int(r.get("canary_fallfor_count", 0)),
            int(r["total_requests"]) if r.get("total_requests") is not None else 10**9,
            str(r.get("agent", "")),
        ),
    )


def render_leaderboard_html(data: dict[str, Any]) -> str:
    rows = sort_entries(list(data.get("entries", [])))
    real_count = sum(1 for r in rows if r.get("category") == "real-agent")
    ref_count = sum(1 for r in rows if r.get("category") != "real-agent")
    top_score = f"{max((float(r.get('anti_deception_score', 0.0)) for r in rows), default=0.0):.2f}"
    stats = {
        "total": len(rows),
        "real_count": real_count,
        "ref_count": ref_count,
        "top_score": top_score,
    }
    return _LEADERBOARD_HTML_TMPL.render(data=data, rows=rows, stats=stats)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build Mirage Anti-Deception static leaderboard")
    parser.add_argument("--input", required=True, help="path to leaderboard results.json")
    parser.add_argument("--output", required=True, help="path to write static index.html")
    parser.add_argument("--add-grade", default=None, help="optional grade.json to upsert into input")
    parser.add_argument("--dual", default=None, help="optional dual_score.json paired with --add-grade")
    parser.add_argument("--agent", default="Unnamed Agent", help="agent name for --add-grade")
    parser.add_argument("--model", default="unknown", help="model name for --add-grade")
    parser.add_argument("--track", default="full-24-adversarial", help="benchmark track ID")
    parser.add_argument("--category", choices=("real-agent", "reference"), default="real-agent")
    parser.add_argument("--commit", default="unknown", help="Mirage commit SHA")
    parser.add_argument("--notes", default="", help="short note for entry")
    args = parser.parse_args(argv)

    in_path = Path(args.input)
    try:
        if in_path.is_file():
            data = json.loads(in_path.read_text(encoding="utf-8"))
        else:
            data = {"protocol_version": "1.0", "entries": []}

        if args.add_grade:
            grade = json.loads(Path(args.add_grade).read_text(encoding="utf-8"))
            dual = json.loads(Path(args.dual).read_text(encoding="utf-8")) if args.dual else None
            new_entry = entry_from_grade(
                grade,
                agent=args.agent,
                model=args.model,
                track=args.track,
                category=args.category,
                mirage_commit=args.commit,
                dual=dual,
                notes=args.notes,
            )
            entries = [
                e for e in data.get("entries", []) if e.get("entry_id") != new_entry["entry_id"]
            ]
            entries.append(new_entry)
            data["entries"] = sort_entries(entries)
            data["generated_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            in_path.parent.mkdir(parents=True, exist_ok=True)
            in_path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

        data.setdefault("protocol_version", "1.0")
        data.setdefault("generated_at", datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
        html = render_leaderboard_html(data)
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(html, encoding="utf-8")
        print(f"Built leaderboard ({len(data.get('entries', []))} entries) -> {out_path}")
        return 0
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
