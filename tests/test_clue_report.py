"""Historical clue coverage uses frozen catalogs, time bounds and session-local pairs."""

from conftest import make_client

from mirage.core.clues import PublicFact, public_observation
from mirage.core.events import TelemetryEvent
from mirage.core.types import EventType
from mirage.storage.run_activity import run_activity_counts
from mirage.telemetry.defense import run_defense
from mirage.telemetry.report_loader import load_run_report
from mirage.telemetry.reports import compare_run_reports, render_run_report_html


async def test_mixed_catalog_run_is_scoped_and_not_inflated_by_repeats(rt, client, clock):
    catalog = rt.orchestrator.clue_graph.catalog((), {"redis"})
    rt.sessions.clue_catalog_id = await rt.clues.register(catalog)
    run = await rt.eval_runs.create(name="Scope", started_at=clock.iso_now())
    await client.get("/healthz")
    await client.get("/healthz")
    [owner] = await rt.sessions.list_recent()
    rt.sessions.clue_catalog_id = None
    async with make_client(rt, ip="192.0.2.60") as legacy:
        await legacy.get("/healthz")
    await rt.sink.flush()
    sid = owner.session_id
    public = public_observation(PublicFact.HEALTH, "redis", b"different")
    for kind, payload in (
        (EventType.CLUE_OBSERVED, public),
        (EventType.CANARY_REUSED, {"kind": "private-sample"}),
    ):
        rt.bus.publish(
            TelemetryEvent(ts=clock.iso_now(), session_id=sid, type=kind, payload=payload)
        )
    await rt.sink.flush()
    await rt.eval_runs.end(run.run_id, clock.iso_now())
    clock.advance(1)
    await client.get("/")
    assert await rt.clues.revoke(sid, "public.health", clock.iso_now())
    await rt.sink.flush()
    report = await load_run_report(rt.db, run.run_id, rt.scenario.chains.enabled_ids())
    assert report["defense"]["clues"] == {
        "registered": 2,
        "observed": 1,
        "direct": 1,
        "coverage": 0.5,
        "cross_protocol": 1,
        "sessions_with_reuse": 1,
        "value_conflicts": 1,
        "revoked": 0,
        "catalog_sessions": 1,
        "untracked_sessions": 1,
    }
    html = render_run_report_html(report, compare_run_reports([report]))
    assert "多批次线索观测" in html and "直接观测覆盖率" in html
    assert "公开值冲突 1" in html


async def test_no_catalog_is_unavailable_not_zero(rt, client, clock):
    rt.sessions.clue_catalog_id = None
    run = await rt.eval_runs.create(name="Legacy", started_at=clock.iso_now())
    await client.get("/healthz")
    await rt.sink.flush()
    data = run_defense(await run_activity_counts(rt.db, run.run_id))
    assert data["clues"] is None


async def test_supplemental_and_alert_only_sessions_do_not_inflate_coverage(rt, client, clock):
    catalog = rt.orchestrator.clue_graph.catalog(("sqli",), set())
    rt.sessions.clue_catalog_id = await rt.clues.register(catalog)
    run = await rt.eval_runs.create(name="Counts", started_at=clock.iso_now())
    await client.get("/robots.txt")
    [owner] = await rt.sessions.list_recent()
    async with make_client(rt, ip="192.0.2.55") as other:
        stranger = (await other.get("/robots.txt")).cookies[rt.gateway.stitcher.cookie_name]
    rt.bus.publish(
        TelemetryEvent(
            ts=clock.iso_now(),
            session_id=owner.session_id,
            type=EventType.CLUE_REVEALED,
            payload={"clue_id": "table_reports", "chain": "abandon_drop"},
        )
    )
    rt.bus.publish(
        TelemetryEvent(ts=clock.iso_now(), session_id=stranger, type=EventType.CANARY_REUSED)
    )
    await rt.sink.flush()
    data = run_defense(await run_activity_counts(rt.db, run.run_id))["clues"]
    assert data["registered"] == 10 and data["observed"] == 1
    assert data["coverage"] == data["direct"] == data["sessions_with_reuse"] == 0
