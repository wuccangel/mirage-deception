"""Regression checks for P7 run scoping and concurrent first requests."""

import asyncio
from contextlib import AsyncExitStack

from conftest import make_client

from mirage.telemetry.report_loader import load_run_report


async def test_browser_does_not_reopen_ended_run_or_its_jobs(rt, client, clock):
    rt.scenario.async_jobs.enabled = True
    run = await rt.eval_runs.create(name="a", started_at=clock.iso_now())
    job = await client.post("/api/v1/jobs", json={"kind": "config_rebuild"})
    original = client.cookies[rt.gateway.stitcher.cookie_name]
    await rt.sink.flush()
    await rt.eval_runs.end(run.run_id, clock.iso_now())
    before = await load_run_report(rt.db, run.run_id, None)
    clock.advance(1)
    next_run = await rt.eval_runs.create(name="b", started_at=clock.iso_now())
    response = await client.get(job.headers["location"])
    assert response.status_code == 404
    sid = client.cookies[rt.gateway.stitcher.cookie_name]
    assert sid != original and (await rt.sessions.get(sid)).run_id == next_run.run_id
    await client.get("/healthz")
    await rt.sink.flush()
    assert await load_run_report(rt.db, run.run_id, None) == before
    assert (await rt.sessions.get(original)).request_count == 1
    assert (await rt.sessions.get(sid)).request_count == 2


async def test_alert_link_never_changes_run_membership_or_links_closed_runs(rt, client, clock):
    await client.get("/healthz")
    [peer] = await rt.sessions.list_recent()
    run = await rt.eval_runs.create(name="scope", started_at=clock.iso_now())
    await client.get("/healthz")
    [member] = await rt.sessions.list_for_run(run.run_id)
    await rt.sessions.link_active_peer(peer.session_id, member.session_id)
    assert len(await rt.sessions.list_links_for_session(member.session_id)) == 1
    assert (await rt.sessions.get(peer.session_id)).run_id is None
    assert await rt.sessions.count_for_run(run.run_id) == 1
    await rt.eval_runs.end(run.run_id, clock.iso_now())
    async with make_client(rt, ip="192.0.2.8") as second:
        await second.get("/healthz")
        later = second.cookies[rt.gateway.stitcher.cookie_name]
    await rt.sessions.link_active_peer(later, member.session_id)
    assert not await rt.sessions.list_links_for_session(later)


async def test_cookie_respects_start_end_and_return_to_unbound_scope(rt, client, clock):
    key = rt.gateway.stitcher.cookie_name
    await client.get("/healthz")
    unbound = client.cookies[key]
    run = await rt.eval_runs.create(name="scoped", started_at=clock.iso_now())
    await client.get("/healthz")
    bound = client.cookies[key]
    assert unbound != bound and (await rt.sessions.get(bound)).run_id == run.run_id
    await rt.eval_runs.end(run.run_id, clock.iso_now())
    await client.get("/healthz")
    assert client.cookies[key] == unbound
    assert await rt.sessions.count_for_run(run.run_id) == 1


async def test_concurrent_first_requests_create_one_fingerprint_record(rt, clock):
    run = await rt.eval_runs.create(name="concurrent", started_at=clock.iso_now())
    async with AsyncExitStack() as stack:
        clients = [await stack.enter_async_context(make_client(rt)) for _ in range(12)]
        results = await asyncio.gather(*(c.get("/healthz") for c in clients))
        assert all(r.status_code == 200 for r in results)
        assert len({c.cookies[rt.gateway.stitcher.cookie_name] for c in clients}) == 1
    [owner] = await rt.sessions.list_for_run(run.run_id)
    assert owner.request_count == 12
    assert len(await rt.requests.list_for_session(owner.session_id)) == 12
    assert len(rt.gateway._locks) == 0
