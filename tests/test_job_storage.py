"""Persistence, isolation, conditional updates and virtual export quotas."""

from __future__ import annotations

import asyncio

from conftest import make_client

from mirage.storage.db import Database
from mirage.storage.jobs import JobRepo


async def _owner(client, rt):
    result = await client.get("/healthz")
    return result.cookies[rt.gateway.stitcher.cookie_name]


async def _create(repo, owner, now_ms=1000, limit=1):
    return await repo.create(owner, now_ms, interval_ms=1000, ttl_ms=5000, limit=limit)


async def test_job_lookup_and_observation_are_owner_scoped(rt, client):
    repo = JobRepo(rt.db)
    owner = await _owner(client, rt)
    async with make_client(rt, ip="198.51.100.27") as other:
        stranger = await _owner(other, rt)
    job = await _create(repo, owner)
    assert await repo.get(stranger, job.job_id, 2000) is None
    assert not await repo.observe(stranger, job.job_id, 2000, 1)
    assert await repo.get(owner, job.job_id, 2000) == job
    assert await _create(repo, stranger) is not None


async def test_atomic_quota_and_progress_under_concurrent_calls(rt, client):
    repo = JobRepo(rt.db)
    owner = await _owner(client, rt)
    results = await asyncio.gather(*(_create(repo, owner, limit=2) for _ in range(12)))
    admitted = [job for job in results if job]
    assert len(admitted) == len({job.job_id for job in admitted}) == 2
    job_id = admitted[0].job_id
    writes = await asyncio.gather(*(repo.observe(owner, job_id, 4000, 3) for _ in range(8)))
    assert sum(writes) == 1
    assert not await repo.observe(owner, job_id, 3000, 2)
    assert (await repo.get(owner, job_id, 3000)).observed_step == 3


async def test_exact_expiry_frees_quota_before_physical_cleanup(rt, client):
    repo = JobRepo(rt.db)
    owner = await _owner(client, rt)
    job = await _create(repo, owner)
    assert await repo.get(owner, job.job_id, 5999) == job
    assert await _create(repo, owner, 5999) is None
    assert await repo.get(owner, job.job_id, 6000) is None
    assert not await repo.observe(owner, job.job_id, 6000, 4)
    replacement = await _create(repo, owner, 6000)
    assert replacement is not None
    assert await repo.purge_expired(6000) == 1
    assert await repo.purge_expired(6000) == 0
    assert await repo.get(owner, replacement.job_id, 6000) == replacement


async def test_job_schedule_visible_from_reopened_database(rt, client):
    owner = await _owner(client, rt)
    repo = JobRepo(rt.db)
    job = await _create(repo, owner)
    assert await repo.observe(owner, job.job_id, 5000, 4)
    second = Database(rt.settings.db_path)
    await second.connect()
    try:
        saved = await JobRepo(second).get(owner, job.job_id, 5000)
        assert saved.observed_step == 4
        assert (saved.created_ms, saved.interval_ms, saved.expires_ms) == (1000, 1000, 6000)
    finally:
        await second.close()
