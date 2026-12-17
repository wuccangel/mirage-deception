"""Every simulated work type shares one quota; no job accepts executable input."""

import json
import sqlite3
from typing import get_args

import httpx
import pytest

from mirage.core.types import JobKind
from mirage.dashboard.admin_app import create_admin_app
from mirage.gateway.jobs import EXPORT_PATH, JOBS_PATH
from mirage.storage.db import Database
from mirage.storage.jobs import JobRepo


async def test_job_kinds_share_quota_and_keep_identity_across_views(rt, client, clock):
    rt.scenario.async_jobs.enabled = True
    kinds = get_args(JobKind)
    rt.scenario.async_jobs.max_per_session = len(kinds)
    doc = (await client.get("/api/v1/openapi.json")).json()
    schema = doc["paths"][JOBS_PATH]["post"]["requestBody"]["content"]["application/json"]["schema"]
    assert schema["properties"]["kind"]["enum"] == list(kinds)
    locations = {}
    for kind in kinds:
        accepted = await client.post(JOBS_PATH, json={"kind": kind})
        assert accepted.status_code == 202 and accepted.json()["kind"] == kind
        locations[kind] = accepted.headers["location"]
    assert (await client.post(EXPORT_PATH)).status_code == 429
    clock.advance(4)
    for kind, location in locations.items():
        data = (await client.get(location)).json()
        assert data["kind"] == kind and data["done"] and data["poll_after_ms"] == 0
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_admin_app(rt)),
        base_url="http://admin.test",
        headers={"Authorization": "Bearer test-token"},
    ) as admin:
        jobs = (await admin.get("/api/jobs")).json()["items"]
        assert {j["kind"] for j in jobs} == set(kinds)
        for job in jobs:
            detail = (await admin.get(f"/api/jobs/{job['job_id']}/timeline")).json()
            assert detail["kind"] == job["kind"]
    [owner] = await rt.sessions.list_recent()
    assert not await rt.deltas.load(owner.session_id)
    events = await rt.events.list_for_session(owner.session_id)
    submitted = [json.loads(e["payload_json"]) for e in events if e["type"] == "job.created"]
    assert [e["kind"] for e in submitted] == list(kinds)


@pytest.mark.parametrize(
    "data", [{}, {"kind": None}, {"kind": "arbitrary"}, {"kind": "batch_review", "extra": 1}, []]
)
async def test_only_fixed_types_are_accepted(rt, client, data):
    rt.scenario.async_jobs.enabled = True
    assert (await client.post(JOBS_PATH, json=data)).status_code == 400
    assert not await rt.db.fetchall("SELECT * FROM async_jobs")


async def test_bad_body_and_method_do_not_create_jobs(rt, client):
    rt.scenario.async_jobs.enabled = True
    assert (await client.get(JOBS_PATH)).status_code == 405
    assert (await client.post(JOBS_PATH, content=b"x" * 513)).status_code == 413
    assert (await client.post(JOBS_PATH, content=b"{")).status_code == 400
    assert not await rt.db.fetchall("SELECT * FROM async_jobs")


async def test_existing_schedule_migrates_as_export(tmp_path):
    path = tmp_path / "legacy.db"
    old = sqlite3.connect(path)
    try:
        old.executescript(
            "CREATE TABLE async_jobs(job_id TEXT PRIMARY KEY,session_id TEXT,created_ms INTEGER,"
            "interval_ms INTEGER,expires_ms INTEGER,observed_step INTEGER);"
            "INSERT INTO async_jobs VALUES ('old','owner',0,1000,10000,2);"
        )
    finally:
        old.close()
    db = Database(path)
    await db.connect()
    try:
        job = await JobRepo(db).get("owner", "old", 5000)
        assert job.kind == "report_export" and job.observed_step == 2
    finally:
        await db.close()
