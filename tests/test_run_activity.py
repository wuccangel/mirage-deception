"""Historical defense reporting is run-scoped and independent of live projections."""

import json
from datetime import timedelta

from conftest import make_client

from mirage.core.events import TelemetryEvent
from mirage.core.types import EventType as E
from mirage.storage.run_activity import run_activity_counts


async def _start(rt, clock):
    run = await rt.eval_runs.create(name="telemetry", started_at=clock.iso_now())
    async with make_client(rt) as client:
        response = await client.get("/healthz")
        sid = response.cookies[rt.gateway.stitcher.cookie_name]
    return run.run_id, sid


def _event(ts, sid, kind, **payload):
    return TelemetryEvent(ts=ts, session_id=sid, type=kind, payload=payload)


async def test_count_all_bound_sessions_and_events_not_only_report_samples(rt, clock):
    rid, sid = await _start(rt, clock)
    now = clock.iso_now()
    await rt.db.executemany(
        "INSERT INTO sessions (session_id,actor_id,run_id,fingerprint,world_seed,fsm_state,"
        "created_at,last_seen) VALUES (?,?,?,?,?,?,?,?)",
        [(f"s{i}", "actor", rid, "fp", 1, "SURFACE_RECON", now, now) for i in range(501)],
    )
    await rt.events.add_many(
        [_event(now, sid, E.WAF_BLOCKED, rule="W202", mode="balanced") for _ in range(2001)]
        + [
            _event(now, "s500", E.WAF_BLOCKED, rule="W202", mode="strict"),
            _event(now, "s500", E.RESPONSE_SENT, status=403),
            _event(now, "s500", E.WAF_BLOCKED, rule="private-sample", mode="private-sample"),
            _event(now, "s500", E.PROTOCOL_COMMAND, protocol="private-sample"),
        ]
    )
    counts = await run_activity_counts(rt.db, rid)
    assert counts["totals"]["sessions"] == 502
    assert counts["totals"]["waf_sessions"] == 2
    assert counts["waf_rules"] == {"W202": 2002, "unknown": 1}
    assert counts["waf_modes"] == {"balanced": 2001, "strict": 1, "unknown": 1}
    assert "private-sample" not in json.dumps(counts)


async def test_other_runs_and_out_of_window_records_do_not_enter_summary(rt, clock):
    rid, sid = await _start(rt, clock)
    start = clock.iso_now()
    before = (clock.now() - timedelta(milliseconds=1)).isoformat(timespec="milliseconds")
    clock.advance(1)
    end = clock.iso_now()
    await rt.eval_runs.end(rid, end)
    clock.advance(0.001)
    other, second = await _start(rt, clock)
    after = clock.iso_now()
    await rt.events.add_many(
        [
            _event(ts, owner, E.PROTOCOL_COMMAND, protocol="redis")
            for ts, owner in [
                (before, sid),
                (start, sid),
                (end, sid),
                (after, sid),
                (after, second),
            ]
        ]
        + [
            _event(end, sid, E.PROTOCOL_CONNECTED, protocol="redis"),
            _event(end, sid, E.PROTOCOL_CEILING_HIT, protocol="redis"),
            _event(end, sid, E.PROTOCOL_CONNECTED, protocol="mq"),
            _event(end, sid, E.POLICY_UPDATED, source="admin"),
        ]
    )
    for ts, mode in [(start, "strict"), (end, None), (after, "off")]:
        await rt.sessions.record_waf_decision(
            sid,
            ts=ts,
            source="admin",
            waf_mode=mode,
            previous_mode="off",
            effective_mode=mode or "off",
        )
    counts = await run_activity_counts(rt.db, rid)
    assert counts["protocol.command"] == {"redis": 2}
    assert counts["protocol.connected"] == {"redis": 1, "mq": 1}
    assert counts["protocol.ceiling_hit"] == {"redis": 1}
    assert counts["protocol.sessions"] == {"redis": 1, "mq": 1}
    assert counts["totals"]["protocol_sessions"] == 1
    assert counts["policy_modes"] == {"strict": 1, "off": 1}
    assert counts["totals"]["policy_resets"] == counts["totals"]["policy_sessions"] == 1
    assert (await run_activity_counts(rt.db, other))["protocol.command"] == {"redis": 1}


async def test_job_observations_survive_expiry_and_skip_unobserved_states(rt, clock):
    rid, sid = await _start(rt, clock)
    rt.scenario.async_jobs.enabled = True
    job = await rt.jobs.submit(sid)
    await rt.jobs.submit(sid)
    clock.advance(4)
    assert (await rt.jobs.poll(sid, job.job_id)).progress.done
    await rt.sink.flush()
    counts = await run_activity_counts(rt.db, rid)
    assert counts["totals"]["jobs_created"] == 2
    assert counts["totals"]["job_changes"] == counts["totals"]["jobs_terminal"] == 1
    assert job.job_id not in json.dumps(counts)
    clock.advance(900)
    assert await rt.jobs.cleanup() == 2
    assert await run_activity_counts(rt.db, rid) == counts
