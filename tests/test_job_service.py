"""Virtual job scheduling, durable timing and bounded event publication."""

import asyncio
import json

from conftest import make_client

from mirage.config.scenario import AsyncJobsCfg
from mirage.config.settings import Settings
from mirage.core.types import EventType
from mirage.runtime import Runtime


async def _owner(client, rt):
    result = await client.get("/healthz")
    return result.cookies[rt.gateway.stitcher.cookie_name]


async def test_disabled_jobs_create_no_records(rt, client):
    owner = await _owner(client, rt)
    assert await rt.jobs.submit(owner) is None
    assert await rt.jobs.poll(owner, "missing") is None
    assert not await rt.db.fetchall("SELECT * FROM async_jobs")


async def test_only_new_observed_steps_produce_events(rt, client, clock):
    rt.scenario.async_jobs.enabled = True
    owner = await _owner(client, rt)
    job = await rt.jobs.submit(owner)
    assert job.progress.status == "queued"
    clock.advance(2)
    peek = await rt.jobs.poll(owner, job.job_id, observe=False)
    assert peek.progress.status == "verifying"
    [row] = await rt.db.fetchall("SELECT observed_step FROM async_jobs")
    assert row["observed_step"] == 0
    snapshots = await asyncio.gather(*(rt.jobs.poll(owner, job.job_id) for _ in range(5)))
    assert all(snapshot == peek for snapshot in snapshots)
    clock.advance(2)
    terminal = await rt.jobs.poll(owner, job.job_id)
    assert terminal.progress.done and terminal.progress.poll_after_ms == 0
    clock.advance(-1)
    assert await rt.jobs.poll(owner, job.job_id) == terminal
    await rt.sink.flush()
    events = [
        row for row in await rt.events.list_for_session(owner) if row["type"].startswith("job.")
    ]
    assert [row["type"] for row in events] == [
        EventType.JOB_CREATED,
        EventType.JOB_STATE_CHANGED,
        EventType.JOB_STATE_CHANGED,
    ]
    assert [json.loads(row["payload_json"])["status"] for row in events] == [
        "queued",
        "verifying",
        "blocked_by_policy",
    ]


async def test_restart_uses_original_schedule_and_purges_expired(tmp_path, scenario, clock):
    settings = Settings(
        db_path=tmp_path / "jobs.db",
        realistic_latency_enabled=False,
        llm_enabled=False,
        _env_file=None,
    )
    scenario.async_jobs = AsyncJobsCfg(enabled=True, ttl_seconds=5)
    first = Runtime(settings, scenario, clock)
    await first.start()
    try:
        async with make_client(first) as client:
            owner = await _owner(client, first)
            job = await first.jobs.submit(owner)
    finally:
        await first.stop()

    clock.advance(2)
    scenario.async_jobs = AsyncJobsCfg(enabled=True, poll_interval_ms=5000)
    second = Runtime(settings, scenario, clock)
    await second.start()
    try:
        resumed = await second.jobs.poll(owner, job.job_id)
        assert resumed.progress.status == "verifying"
        assert resumed.progress.poll_after_ms == 1000
    finally:
        await second.stop()

    clock.advance(3)
    third = Runtime(settings, scenario, clock)
    await third.start()
    try:
        assert not await third.db.fetchall("SELECT * FROM async_jobs")
        assert await third.jobs.poll(owner, job.job_id) is None
    finally:
        await third.stop()
