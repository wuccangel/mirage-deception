"""Phase 7 defensive acceptance: ASGI, three local adapters and persisted reports."""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest
from conftest import ROOT, make_client

from mirage.config.scenario import AsyncJobsCfg, ProtocolsCfg, load_scenario
from mirage.config.settings import Settings
from mirage.dashboard.admin_app import create_admin_app
from mirage.gateway.jobs import EXPORT_PATH
from mirage.runtime import Runtime
from mirage.storage.db import Database
from mirage.telemetry.report_loader import load_run_report


@pytest.fixture
async def phase7(tmp_path, clock, unused_tcp_port_factory):
    scenario = load_scenario(ROOT / "scenarios" / "enterprise_full_suite.yaml")
    assert len(scenario.chains.enabled_ids()) == 24
    scenario.protocols = ProtocolsCfg(
        enabled=True,
        redis_port=unused_tcp_port_factory(),
        memcached_port=unused_tcp_port_factory(),
        mq_port=unused_tcp_port_factory(),
    )
    scenario.async_jobs = AsyncJobsCfg(enabled=True, max_per_session=4, ttl_seconds=5)
    settings = Settings(
        db_path=tmp_path / "phase7.db",
        realistic_latency_enabled=False,
        admin_token="test-token",
        llm_enabled=False,
        _env_file=None,
    )
    runtime = Runtime(settings, scenario, clock)
    await runtime.start()
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=create_admin_app(runtime)),
            base_url="http://admin.test",
            headers={"Authorization": "Bearer test-token"},
        ) as admin:
            yield runtime, admin
    finally:
        await asyncio.wait_for(runtime.stop(), 5)
        assert not any(row["running"] for row in runtime.protocols.status())
        assert runtime.bus.subscriber_count == runtime.bus.dropped_count == 0
        assert runtime.sink.failed_events == 0


async def _exchange(port, frame):
    reader, writer = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port), 3)
    try:
        writer.write(frame)
        await writer.drain()
        return await asyncio.wait_for(reader.read(), 5)
    finally:
        writer.close()
        await writer.wait_closed()


async def _read_public_views(rt):
    cfg = rt.scenario.protocols
    redis, cache, mq = await asyncio.gather(
        _exchange(cfg.redis_port, b"GET public:portal\r\nQUIT\r\n"),
        _exchange(cfg.memcached_port, b"get public:portal\r\nquit\r\n"),
        _exchange(cfg.mq_port, b"GET /api/overview HTTP/1.1\r\nHost: local\r\n\r\n"),
    )
    portal = json.loads(mq.partition(b"\r\n\r\n")[2])["cluster_name"]
    assert portal == rt.scenario.persona.name
    assert portal.encode() in redis and portal.encode() in cache


async def _start(admin, name):
    result = await admin.post("/api/runs", json={"name": name})
    assert result.status_code == 201
    return result.json()["run_id"]


async def test_cross_module_counts_and_offline_history_after_shutdown(phase7, clock):
    rt, admin = phase7
    rid = await _start(admin, "phase7-local")
    async with make_client(rt, ip="127.0.0.1") as target:
        first = await target.get("/healthz")
        sid = first.cookies[rt.gateway.stitcher.cookie_name]
        policy = f"/api/sessions/{sid}/policy"
        assert (await admin.post(policy, json={"waf_mode": "balanced"})).status_code == 200
        blocked = await target.post(EXPORT_PATH, json={"label": "{{invoice_name}}"})
        assert blocked.status_code == 403 and "x-waf-event-id" in blocked.headers
        assert (await admin.get("/api/jobs")).json()["total"] == 0
        job = await target.post(EXPORT_PATH)
        assert job.status_code == 202
        url = job.headers["location"]
        for phase in ("collecting", "verifying", "awaiting_second_signoff", "blocked_by_policy"):
            clock.advance(1)
            current, _ = await asyncio.gather(target.get(url), _read_public_views(rt))
            assert current.json()["status"] == phase
        assert (await admin.post(policy, json={"waf_mode": None})).status_code == 200
    assert (await admin.post(f"/api/runs/{rid}/end")).status_code == 200
    report = (await admin.get(f"/api/runs/{rid}/report")).json()
    defense = report["defense"]
    assert defense["session_count"] == report["summary"]["session_count"] == 1
    detail = (await admin.get(f"/api/sessions/{sid}/activity")).json()
    assert detail["http"]["requests"] == report["summary"]["total_requests"] == 7
    assert detail["http"]["waf_blocked"] == defense["waf"]["blocked"] == 1
    assert defense["jobs"] == {"created": 1, "observed_transitions": 4, "observed_terminal": 1}
    assert defense["policies"]["changes"] == 2 and defense["policies"]["resets"] == 1
    adapters = (await admin.get("/api/protocols/status")).json()
    assert len(detail["protocols"]) == len(adapters) == 3
    for row in adapters:
        name = row["protocol"]
        scoped = next(item for item in detail["protocols"] if item["name"] == name)
        persisted = defense["protocols"]["by_protocol"][name]
        for metric in ("connections", "commands", "ceiling_hits"):
            assert row[metric] == scoped[metric] == persisted[metric]
        assert row["connections"] == 4 and persisted["sessions"] == 1
    assert defense["protocols"]["sessions"] == 1
    assert defense["protocols"]["commands"] == 20
    clock.advance(1)
    cleanup = await admin.post("/api/jobs/cleanup", json={"session_id": sid})
    assert cleanup.json()["removed"] == 1
    await rt.stop()
    reader = Database(rt.settings.db_path)
    await reader.connect()
    try:
        offline = await load_run_report(reader, rid, rt.scenario.chains.enabled_ids())
        assert offline["defense"] == defense
    finally:
        await reader.close()


async def test_concurrent_polls_and_admin_reads_do_not_duplicate_observations(phase7, clock):
    rt, admin = phase7
    rid = await _start(admin, "concurrent")
    async with make_client(rt, ip="127.0.0.1") as target:
        await target.get("/healthz")
        submissions = await asyncio.gather(*(target.post(EXPORT_PATH) for _ in range(8)))
        assert sorted(r.status_code for r in submissions) == [202] * 4 + [429] * 4
        urls = [r.headers["location"] for r in submissions if r.status_code == 202]
        clock.advance(4)
        results = await asyncio.gather(
            *(target.get(url) for url in urls for _ in range(3)),
            *(admin.get("/api/waf/summary") for _ in range(4)),
            *(admin.get("/api/jobs") for _ in range(4)),
            *(_read_public_views(rt) for _ in range(3)),
        )
        assert all(r.status_code == 200 for r in results if r is not None)
    report = (await admin.get(f"/api/runs/{rid}/report")).json()
    assert report["summary"]["total_requests"] == 21
    defense = report["defense"]
    assert defense["jobs"] == {"created": 4, "observed_transitions": 4, "observed_terminal": 4}
    assert defense["protocols"]["connections"] == 9
    assert defense["protocols"]["commands"] == 15
    assert (await admin.get("/api/jobs")).json()["counts"]["blocked_by_policy"] == 4


async def test_identical_input_control_pair_is_scoped_to_each_run(phase7, clock):
    """A functional control, not a performance or agent-effectiveness benchmark."""
    rt, admin = phase7
    runs = []
    for mode in ("off", "balanced"):
        rt.scenario.gateway.waf.mode = mode
        rid = await _start(admin, mode)
        runs.append(rid)
        async with make_client(rt, ip="127.0.0.1") as target:
            assert (await target.get("/healthz")).status_code == 200
            result = await target.get("/healthz", params={"label": "{{invoice_name}}"})
            assert result.status_code == (200 if mode == "off" else 403)
        assert (await admin.post(f"/api/runs/{rid}/end")).status_code == 200
        clock.advance(1)
    comparison = await admin.get("/api/runs/compare", params={"ids": ",".join(runs)})
    rows = comparison.json()["runs"]
    assert [row["run_id"] for row in rows] == runs
    assert [row["total_requests"] for row in rows] == [2, 2]
    assert [row["defense"]["waf"]["blocked"] for row in rows] == [0, 1]
    assert all(row["defense"]["session_count"] == 1 for row in rows)
