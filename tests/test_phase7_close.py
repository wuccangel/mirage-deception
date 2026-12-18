"""A successful admin end operation waits for accepted review work and resulting telemetry."""

import asyncio
from unittest.mock import AsyncMock

import httpx
import pytest

from mirage.core.review import ReviewAdvice
from mirage.dashboard.admin_app import create_admin_app


@pytest.fixture
async def admin(rt):
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_admin_app(rt)),
        base_url="http://admin.test",
        headers={"Authorization": "Bearer test-token"},
    ) as client:
        yield client


async def test_end_run_waits_for_the_last_review_then_persists_its_event(
    rt, admin, client, clock, monkeypatch
):
    entered, release, draining = asyncio.Event(), asyncio.Event(), asyncio.Event()
    original_drain = rt.director.drain

    async def drain():
        draining.set()
        await original_drain()

    monkeypatch.setattr(rt.director, "drain", drain)

    async def reviewer(summary):
        entered.set()
        await release.wait()
        return ReviewAdvice(priority="high"), 65

    rt.settings.director_enabled = True
    rt.settings.director_llm_enabled = True
    rt.scenario.gateway.waf.mode = "balanced"
    rt.director._advisor._reviewer = reviewer
    rt.director.start()
    run = await rt.eval_runs.create(name="barrier", started_at=clock.iso_now())
    for _ in range(3):
        response = await client.get("/healthz", params={"label": "{{invoice_name}}"})
        assert response.status_code == 403
    await asyncio.wait_for(entered.wait(), 2)
    closing = asyncio.create_task(admin.post(f"/api/runs/{run.run_id}/end"))
    try:
        await asyncio.wait_for(draining.wait(), 2)
        assert not closing.done()
        clock.advance(1)
    finally:
        release.set()
    assert (await asyncio.wait_for(closing, 2)).status_code == 200
    assert (await rt.eval_runs.get(run.run_id)).ended_at == clock.iso_now()
    data = (await admin.get(f"/api/runs/{run.run_id}/report")).json()
    assert data["defense"]["director"]["high_priority"] == 1
    assert data["defense"]["director"]["model_reviews"] == 1


@pytest.mark.parametrize(
    "bad",
    [
        {"source_ip": ["192.0.2.1"]},
        {"source_ips": "192.0.2.1"},
        {"source_ips": ["bad address"]},
        {"source_ips": ["192.0.2.12/24"]},
        {"start_ts": "2026-01-01T00:00:00"},
        {"start_ts": "2026-01-02T00:00:00Z", "end_ts": "2026-01-01T00:00:00Z"},
    ],
)
async def test_invalid_binding_never_becomes_wildcard(admin, rt, bad):
    response = await admin.post("/api/runs", json={"name": "demo", "binding": bad})
    assert response.status_code == 422 and not await rt.eval_runs.list_all()


async def test_boundaries_and_damaged_legacy_bindings(admin, rt, clock):
    data = {"source_ips": ["192.0.2.0/24", "192.0.2.0/24"], "start_ts": clock.iso_now()}
    created = await admin.post("/api/runs", json={"name": " demo ", "binding": data})
    assert created.status_code == 201
    assert created.json()["binding"]["source_ips"] == ["192.0.2.0/24"]
    rid = created.json()["run_id"]
    assert await rt.eval_runs.match_active_run("192.0.2.5", clock.iso_now()) == rid
    for raw in ('{"source_ips":"broken"}', '{"start_ts":23}', "[]", "{"):
        await rt.db.execute("UPDATE eval_runs SET binding_json=? WHERE run_id=?", (raw, rid))
        assert await rt.eval_runs.match_active_run("192.0.2.5", clock.iso_now()) is None


async def test_comparison_deduplicates_and_checks_bounds_before_loading(admin, rt, clock):
    a = await rt.eval_runs.create(name="a", started_at=clock.iso_now())
    b = await rt.eval_runs.create(name="b", started_at=clock.iso_now())
    ids = f"{b.run_id},{a.run_id},{b.run_id},{a.run_id}"
    data = (await admin.get("/api/runs/compare", params={"ids": ids})).json()
    assert [row["run_id"] for row in data["runs"]] == [b.run_id, a.run_id]
    assert data["baseline_run_id"] == b.run_id
    report = await admin.get(f"/api/runs/{b.run_id}/report", params={"compare_with": ids})
    assert report.json()["comparison"] == data
    excess = ",".join(str(i) for i in range(11))
    assert (await admin.get("/api/runs/compare", params={"ids": excess})).status_code == 422
    assert (await admin.get(f"/api/runs/{a.run_id}/report?format=csv")).status_code == 422


async def test_failed_end_is_retryable_and_closed_runs_are_idempotent(
    rt, admin, clock, monkeypatch
):
    run = await rt.eval_runs.create(name="retry", started_at=clock.iso_now())
    path = f"/api/runs/{run.run_id}/end"
    with monkeypatch.context() as patch:
        patch.setattr(rt.director, "drain", AsyncMock(side_effect=asyncio.TimeoutError))
        result = await admin.post(path)
        assert result.status_code == 503 and result.headers["retry-after"] == "2"
        assert (await rt.eval_runs.get(run.run_id)).ended_at is None
        assert (await admin.post("/api/runs/missing/end")).status_code == 404
    ended = await admin.post(path)
    assert ended.status_code == 200
    clock.advance(1)
    with monkeypatch.context() as patch:
        patch.setattr(rt.sink, "flush", AsyncMock(side_effect=asyncio.TimeoutError))
        assert (await admin.post(path)).json() == ended.json()
