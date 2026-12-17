"""ASGI tests for opt-in export submission, job polling and routing boundaries."""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock

import pytest
from conftest import make_client

from mirage.config.scenario import WafCfg
from mirage.gateway.jobs import EXPORT_PATH, JOBS_PATH


@pytest.fixture
async def exports(rt, client):
    rt.scenario.async_jobs.enabled = True
    return client


async def test_disabled_by_default_and_existing_get_export_is_unchanged(rt, client):
    paths = (await client.get("/api/v1/openapi.json")).json()["paths"]
    assert JOBS_PATH + "/{job_id}" not in paths
    assert "post" not in paths[EXPORT_PATH]
    assert (await client.post(EXPORT_PATH)).status_code != 202
    previous = await client.get(EXPORT_PATH, params={"sort": "id"})
    rt.scenario.async_jobs.enabled = True
    current = await client.get(EXPORT_PATH, params={"sort": "id"})
    assert current.status_code == previous.status_code == 200
    assert current.json() == previous.json()
    paths = (await client.get("/api/v1/openapi.json")).json()["paths"]
    assert set(paths[EXPORT_PATH]) == {"get", "post"}
    assert "get" in paths[JOBS_PATH + "/{job_id}"]


async def test_job_contract_and_terminal_response(exports, clock):
    submitted = await exports.post(EXPORT_PATH)
    assert submitted.status_code == 202
    job = submitted.json()
    url = submitted.headers["location"]
    assert url == f"{JOBS_PATH}/{job['job_id']}"
    assert job["status"] == "queued" and not job["done"]
    assert job["progress"] == 10 and job["poll_after_ms"] == 1000
    assert submitted.headers["retry-after"] == "1"
    assert submitted.headers["cache-control"] == "no-store"
    assert (await exports.get(url)).json() == job
    for phase in ("collecting", "verifying", "awaiting_second_signoff", "blocked_by_policy"):
        clock.advance(1)
        result = await exports.get(url)
        assert result.status_code == 200
        assert result.json()["status"] == phase
        assert result.headers["cache-control"] == "no-store"
    assert result.json()["done"] and result.json()["poll_after_ms"] == 0
    assert "retry-after" not in result.headers
    clock.advance(20)
    assert (await exports.get(url)).json() == result.json()


async def test_cross_session_unknown_and_expired_jobs_return_uniform_404(rt, exports, clock):
    rt.scenario.async_jobs.ttl_seconds = 5
    response = await exports.post(EXPORT_PATH)
    url = response.headers["location"]
    cookie = rt.gateway.stitcher.cookie_name
    owner = response.cookies[cookie]
    # Even repeated requests from a second browser with the same IP and UA are isolated.
    async with make_client(rt) as stranger:
        for _ in range(2):
            failed = await stranger.get(url)
            assert failed.status_code == 404
            assert stranger.cookies[cookie] != owner
            assert failed.json()["error"]["code"] == "not_found"
    assert (await exports.get(url)).status_code == 200
    assert (await exports.get(JOBS_PATH + "/invalid")).status_code == 404
    clock.advance(5)
    expired = await exports.get(url)
    assert expired.status_code == 404
    assert expired.json()["error"]["code"] == "not_found"
    assert expired.headers["cache-control"] == "no-store"


async def test_job_route_never_calls_chain_or_model(rt, exports, monkeypatch, clock):
    process, fallback = AsyncMock(), AsyncMock()
    monkeypatch.setattr(rt.orchestrator, "process", process)
    monkeypatch.setattr(rt.engine, "try_tier3_fallback", fallback)
    url = (await exports.post(EXPORT_PATH)).headers["location"]
    clock.advance(2)
    head = await exports.head(url)
    assert head.status_code == 200 and not head.content
    [row] = await rt.db.fetchall("SELECT observed_step FROM async_jobs")
    assert row["observed_step"] == 0
    assert (await exports.get(url)).json()["status"] == "verifying"
    invalid_method = await exports.delete(url)
    assert invalid_method.status_code == 405 and invalid_method.headers["allow"] == "GET, HEAD"
    assert (await exports.get(JOBS_PATH + "/" + "0" * 32)).status_code == 404
    process.assert_not_called()
    fallback.assert_not_called()


async def test_waf_runs_before_job_submission(rt, exports):
    rt.scenario.gateway.waf = WafCfg(mode="balanced")
    result = await exports.post(EXPORT_PATH, json={"label": "{{invoice_name}}"})
    assert result.status_code == 403 and "x-waf-event-id" in result.headers
    assert not await rt.db.fetchall("SELECT * FROM async_jobs")


async def test_quota_recovery_after_expiry(rt, exports, clock):
    rt.scenario.async_jobs.max_per_session = 2
    rt.scenario.async_jobs.ttl_seconds = 5
    await exports.get("/healthz")
    results = await asyncio.gather(*(exports.post(EXPORT_PATH) for _ in range(5)))
    assert sorted(item.status_code for item in results) == [202, 202, 429, 429, 429]
    clock.advance(5)
    assert (await exports.post(EXPORT_PATH)).status_code == 202
