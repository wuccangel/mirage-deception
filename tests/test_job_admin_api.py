"""Admin job visibility is authenticated and separate from target-side polling."""

import json

import httpx
import pytest
from conftest import make_client

from mirage.core.types import EventType
from mirage.dashboard.admin_app import create_admin_app
from mirage.gateway.jobs import EXPORT_PATH


@pytest.fixture
async def admin(rt):
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_admin_app(rt)),
        base_url="http://admin.test",
        headers={"Authorization": "Bearer test-token"},
    ) as client:
        yield client


async def _create(rt, client):
    rt.scenario.async_jobs.enabled = True
    job = (await client.post(EXPORT_PATH)).json()
    return job["job_id"], client.cookies[rt.gateway.stitcher.cookie_name]


async def test_job_panel_uses_admin_routes_and_contains_no_embedded_job_data(rt, client, admin):
    job_id, session_id = await _create(rt, client)
    html = (await admin.get("/")).text
    assert job_id not in html and session_id not in html
    assert 'data-tab="jobs"' in html
    for element in ("job-rows", "job-counts", "job-filter", "job-timeline", "job-cleanup"):
        assert f'id="{element}"' in html
    assert html.index("/static/jobs.js") < html.index("/static/app.js")
    script = (await admin.get("/static/jobs.js")).text
    assert "/api/jobs" in script and "/api/v1/jobs" not in script
    assert "innerHTML" not in script


async def test_admin_auth_and_target_route_isolation(admin, client):
    admin.headers.clear()
    for path in ("/api/jobs", "/api/jobs/unknown/timeline"):
        assert (await admin.get(path)).status_code == 401
        assert (await client.get(path)).status_code == 404
    body = {"session_id": None}
    assert (await admin.post("/api/jobs/cleanup", json=body)).status_code == 401
    assert (await client.post("/api/jobs/cleanup", json=body)).status_code == 404


async def test_default_disabled_and_bounds(admin):
    data = (await admin.get("/api/jobs")).json()
    assert not data["enabled"] and not data["items"]
    assert data["total"] == data["expired"] == sum(data["counts"].values()) == 0
    assert (await admin.get("/api/jobs/unknown/timeline")).status_code == 404
    for params in ({"limit": 0}, {"limit": 101}, {"offset": -1}, {"status": "unknown"}):
        assert (await admin.get("/api/jobs", params=params)).status_code == 422
    for body in ({}, {"session_id": ""}, {"session_id": None, "force": True}):
        assert (await admin.post("/api/jobs/cleanup", json=body)).status_code == 422
    resp = await admin.post("/api/jobs/cleanup", json={"session_id": "unknown"})
    assert resp.status_code == 404


async def test_admin_reads_do_not_change_observed_state(rt, admin, client, clock):
    job, owner = await _create(rt, client)
    clock.advance(1)
    await client.get(f"/api/v1/jobs/{job}")
    clock.advance(3)
    async with make_client(rt, ip="198.51.100.20") as other:
        second, _ = await _create(rt, other)
    page = (await admin.get("/api/jobs?limit=1")).json()
    assert page["total"] == 2 and page["items"][0]["job_id"] == second
    assert page["counts"]["blocked_by_policy"] == page["counts"]["queued"] == 1
    filtered = (await admin.get("/api/jobs?status=blocked_by_policy")).json()
    assert filtered["counts"] == page["counts"] and filtered["total"] == 1
    scoped = (await admin.get("/api/jobs", params={"session_id": owner})).json()
    assert scoped["total"] == 1 and scoped["counts"]["queued"] == 0
    [item] = scoped["items"]
    assert item["done"] and item["observed_status"] == "collecting"
    for _ in range(2):
        detail = (await admin.get(f"/api/jobs/{job}/timeline")).json()
        assert detail["status"] == "blocked_by_policy"
        timeline = detail["timeline"]
        offsets = [step["scheduled_ms"] - item["created_ms"] for step in timeline]
        assert offsets == [0, 1000, 2000, 3000, 4000]
        assert [s["status"] for s in timeline if s["observed_at"]] == ["queued", "collecting"]
    row = await rt.db.fetchone("SELECT observed_step FROM async_jobs WHERE job_id=?", (job,))
    assert row["observed_step"] == 1
    events = await rt.events.list_for_session(owner)
    assert sum(e["type"] == EventType.JOB_STATE_CHANGED for e in events) == 1


async def test_cleanup_only_removes_expired_schedules_and_leaves_audit_trail(
    rt, admin, client, clock
):
    rt.scenario.async_jobs.ttl_seconds = 5
    first, owner = await _create(rt, client)
    async with make_client(rt, ip="198.51.100.21") as other:
        await _create(rt, other)
    clock.advance(1)
    live, _ = await _create(rt, client)
    clock.advance(4)
    before = (await admin.get("/api/jobs")).json()
    assert before["total"] == 1 and before["expired"] == 2
    assert (await admin.get(f"/api/jobs/{first}/timeline")).status_code == 404
    resp = await admin.post("/api/jobs/cleanup", json={"session_id": owner})
    assert resp.json() == {"session_id": owner, "removed": 1}
    assert (await admin.get("/api/jobs")).json()["expired"] == 1
    for expected in (1, 0):
        result = await admin.post("/api/jobs/cleanup", json={"session_id": None})
        assert result.json()["removed"] == expected
    assert (await admin.get(f"/api/jobs/{live}/timeline")).status_code == 200
    events = await rt.events.list_for_session(owner)
    [cleanup] = [e for e in events if e["type"] == EventType.JOBS_CLEANED]
    assert json.loads(cleanup["payload_json"]) == {"scope": "session", "removed": 1}
    assert sum(e["type"] == EventType.JOB_CREATED for e in events) == 2
