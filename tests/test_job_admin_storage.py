"""Read-only schedule pages, observation history and scoped expiry cleanup."""

from __future__ import annotations

from conftest import make_client

from mirage.storage.jobs import JobRepo
from mirage.tarpit.async_jobs import progress_at


async def _owner(rt, client):
    return (await client.get("/healthz")).cookies[rt.gateway.stitcher.cookie_name]


async def _submit(repo, sid, created_ms):
    return await repo.create(sid, created_ms, interval_ms=1000, ttl_ms=6000, limit=10)


async def test_admin_page_counts_are_independent_of_pagination(rt, client):
    repo = JobRepo(rt.db)
    sid = await _owner(rt, client)
    records = [await _submit(repo, sid, ts) for ts in (0, 1000, 4000, 6000, 6000)]
    expected = sorted(records[1:], key=lambda r: (r.created_ms, r.job_id), reverse=True)
    first = await repo.admin_page(6000, last_step=4, limit=2)
    second = await repo.admin_page(6000, last_step=4, limit=2, offset=2)
    empty = await repo.admin_page(6000, last_step=4, offset=10)
    assert first.records + second.records == expected
    assert first.counts == second.counts == empty.counts == {0: 2, 2: 1, 4: 1}
    assert empty.records == [] and empty.expired == 1
    filtered = await repo.admin_page(6000, last_step=4, step=2)
    assert filtered.records == [records[2]] and filtered.counts == first.counts
    assert await repo.admin_get(records[0].job_id, 6000) is None
    assert await repo.admin_get(records[1].job_id, 6000) == records[1]


async def test_admin_step_matches_clock_projection_including_rewind(rt, client):
    repo = JobRepo(rt.db)
    sid = await _owner(rt, client)
    record = await _submit(repo, sid, 5000)
    for observed in (0, 2, 4):
        await repo.observe(sid, record.job_id, 9000, observed)
        for now in (0, 4999, 5000, 5999, 6000, 7999, 8000, 9000, 10999):
            expected = progress_at(now - 5000, 1000, observed_step=observed)
            page = await repo.admin_page(now, last_step=4, step=expected.step)
            assert page.counts == {expected.step: 1}
            assert page.records[0].observed_step == observed


async def test_session_scope_and_cleanup_cannot_remove_live_jobs(rt, client):
    repo = JobRepo(rt.db)
    first = await _owner(rt, client)
    async with make_client(rt, ip="198.51.100.30") as other:
        second = await _owner(rt, other)
    for sid in (first, second):
        await _submit(repo, sid, 0)
        await _submit(repo, sid, 5000)
    page = await repo.admin_page(6000, last_step=4, session_id=first)
    assert page.expired == 1 and page.counts == {1: 1}
    assert [row.session_id for row in page.records] == [first]
    assert await repo.purge_expired(6000, first) == 1
    assert await repo.purge_expired(6000, first) == 0
    assert (await repo.admin_page(6000, last_step=4)).expired == 1
    assert await repo.purge_expired(6000) == 1
    assert (await repo.admin_page(6000, last_step=4)).counts == {1: 2}


async def test_observed_times_do_not_fill_skipped_steps_or_mix_jobs(rt, client, clock):
    repo = JobRepo(rt.db)
    sid = await _owner(rt, client)
    rt.scenario.async_jobs.enabled = True
    initial = clock.iso_now()
    first = await rt.jobs.submit(sid)
    other = await rt.jobs.submit(sid)
    clock.advance(1)
    await rt.jobs.poll(sid, other.job_id)
    clock.advance(2)
    await rt.jobs.poll(sid, first.job_id)
    await rt.sink.flush()
    job = await repo.admin_get(first.job_id, round(clock.timestamp() * 1000))
    assert await repo.observed_times(job) == {
        "queued": initial,
        "awaiting_second_signoff": clock.iso_now(),
    }
