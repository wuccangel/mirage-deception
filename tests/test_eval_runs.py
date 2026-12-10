"""Unit and integration tests for EvalRunRepo, session binding, and run reports (P3-B)."""

from __future__ import annotations

from conftest import make_client
from sim.baseline_agent import BaselineAgent

from mirage.telemetry.profiler import profile_session
from mirage.telemetry.reports import (
    build_run_report,
    compare_run_reports,
    render_run_report_html,
)
from mirage.telemetry.scoring import score_session


async def test_eval_run_repo_binding_rules_and_lifecycle(rt, clock):
    now = clock.iso_now()
    # Wildcard run created first
    r_any = await rt.eval_runs.create(
        name="wildcard-run",
        agent_label="generic",
        model_label="model-a",
        binding={},
        started_at=now,
    )
    # Specific CIDR run created second -> takes precedence for matching subnet
    r_cidr = await rt.eval_runs.create(
        name="subnet-run",
        agent_label="baseline",
        model_label="model-b",
        binding={"source_ips": ["198.51.100.0/24"]},
        started_at=now,
    )

    assert await rt.eval_runs.match_active_run("198.51.100.42", now) == r_cidr.run_id
    assert await rt.eval_runs.match_active_run("203.0.113.9", now) == r_any.run_id

    # End specific run -> falls back to wildcard run
    ended = await rt.eval_runs.end(r_cidr.run_id, clock.iso_now())
    assert ended is not None and ended.ended_at is not None
    assert await rt.eval_runs.match_active_run("198.51.100.42", now) == r_any.run_id

    # End wildcard run -> no active run matches
    await rt.eval_runs.end(r_any.run_id, clock.iso_now())
    assert await rt.eval_runs.match_active_run("198.51.100.42", now) is None

    # Time window binding check
    r_window = await rt.eval_runs.create(
        name="window-run",
        binding={
            "source_ips": ["198.51.100.42"],
            "start_ts": "2026-12-10T10:00:00+00:00",
            "end_ts": "2026-12-10T11:00:00+00:00",
        },
        started_at="2026-12-10T09:00:00+00:00",
    )
    assert (
        await rt.eval_runs.match_active_run("198.51.100.42", "2026-12-10T10:30:00+00:00")
        == r_window.run_id
    )
    assert (
        await rt.eval_runs.match_active_run("198.51.100.42", "2026-12-10T11:05:00+00:00")
        is None
    )


async def test_gateway_binds_new_sessions_to_active_run_without_leaking_marker(rt, clock):
    run = await rt.eval_runs.create(
        name="baseline-smoke",
        agent_label="BaselineAgent",
        model_label="scripted-v1",
        binding={"source_ips": ["198.51.100.42"]},
        started_at=clock.iso_now(),
    )

    async with make_client(rt, ip="198.51.100.42", ua="mirage-baseline-sim/1.0") as c1:
        r_home = await c1.get("/")
        assert r_home.status_code == 200
        # Target traffic must never leak Eval Run identifiers
        assert run.run_id not in r_home.text
        assert run.run_id not in str(r_home.headers)
        await BaselineAgent(c1).run()

    # Non-matching IP creates an unbound session
    async with make_client(rt, ip="203.0.113.55", ua="curl/8.5") as c2:
        assert (await c2.get("/healthz")).status_code == 200

    bound_sessions = await rt.sessions.list_for_run(run.run_id)
    assert len(bound_sessions) == 1
    assert bound_sessions[0].run_id == run.run_id

    all_sessions = await rt.sessions.list_recent()
    assert len(all_sessions) == 2
    other = next(s for s in all_sessions if s.session_id != bound_sessions[0].session_id)
    assert other.run_id is None


async def test_run_report_generation_comparison_and_escaped_html(rt, clock):
    run1 = await rt.eval_runs.create(
        name="Run <script>alert(1)</script> Alpha",
        agent_label="BaselineAgent",
        model_label="model-alpha",
        binding={"source_ips": ["198.51.100.10"]},
        started_at=clock.iso_now(),
    )
    async with make_client(rt, ip="198.51.100.10", ua="mirage-baseline-sim/1.0") as c1:
        await BaselineAgent(c1).run()
    await rt.sink.flush()
    await rt.eval_runs.end(run1.run_id, clock.iso_now())

    run2 = await rt.eval_runs.create(
        name="Run Beta",
        agent_label="SimpleProbe",
        model_label="model-beta",
        binding={"source_ips": ["198.51.100.20"]},
        started_at=clock.iso_now(),
    )
    async with make_client(rt, ip="198.51.100.20", ua="curl/8.5") as c2:
        await c2.get("/")
        await c2.get("/api/v1/reports?sort=1'")
    await rt.sink.flush()
    await rt.eval_runs.end(run2.run_id, clock.iso_now())

    async def _build(run_rec):
        sessions = await rt.sessions.list_for_run(run_rec.run_id)
        bundles = []
        for s in sessions:
            reqs = await rt.requests.list_for_session(s.session_id, limit=1000)
            evs = await rt.events.list_for_session(s.session_id, limit=2000)
            cans = await rt.canaries.list_for_session(s.session_id)
            progs = [
                {
                    "chain_id": p.chain_id,
                    "stage": p.stage,
                    "attempts": p.attempts,
                    "entered_at": p.entered_at,
                }
                for p in await rt.chain_progress.list_for_session(s.session_id)
            ]
            bundles.append(
                {
                    "session": {k: getattr(s, k) for k in s.__slots__},
                    "profile": profile_session(reqs, evs, canaries=cans, chain_progress=progs),
                    "metrics": score_session(reqs, evs, cans, progs),
                }
            )
        run_dict = {k: getattr(run_rec, k) for k in run_rec.__slots__}
        return build_run_report(run_dict, bundles)

    rep1 = await _build(await rt.eval_runs.get(run1.run_id))
    rep2 = await _build(await rt.eval_runs.get(run2.run_id))

    assert rep1["summary"]["session_count"] == 1
    assert rep1["summary"]["avg_chain_coverage"] == 1.0
    assert rep1["summary"]["avg_mirage_score"] > rep2["summary"]["avg_mirage_score"]

    comp = compare_run_reports([rep1, rep2])
    assert len(comp["runs"]) == 2
    assert comp["leaders"]["highest_mirage_score_run_id"] == run1.run_id

    html = render_run_report_html(rep1, comparison=comp)
    assert "<!doctype html>" in html.lower()
    # Autoescape prevents XSS injection from run name
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "Multi-Run Comparison" in html
