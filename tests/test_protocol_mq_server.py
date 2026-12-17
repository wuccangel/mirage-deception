"""MQ-only and combined adapter checks on temporary loopback ports."""

from __future__ import annotations

import asyncio
import json
import socket

import httpx
import pytest
from conftest import make_client

from mirage.config.scenario import ProtocolsCfg
from mirage.config.settings import Settings
from mirage.core.types import EventType
from mirage.dashboard.admin_app import create_admin_app
from mirage.runtime import Runtime


def _runtime(scenario, clock, *, mq_port, redis_port=None, memcached_port=None):
    scenario.protocols = ProtocolsCfg(
        enabled=True, redis_port=redis_port, memcached_port=memcached_port, mq_port=mq_port
    )
    return Runtime(
        Settings(
            db_path=":memory:",
            llm_enabled=False,
            realistic_latency_enabled=False,
            admin_token="test-token",
            _env_file=None,
        ),
        scenario,
        clock,
    )


@pytest.fixture
async def mq(scenario, clock, unused_tcp_port):
    runtime = _runtime(scenario, clock, mq_port=unused_tcp_port)
    await runtime.start()
    try:
        yield runtime, unused_tcp_port
    finally:
        await runtime.stop()


async def _exchange(port, data):
    reader, writer = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port), 2)
    try:
        writer.write(data)
        await writer.drain()
        return await asyncio.wait_for(reader.read(), 2)
    finally:
        writer.close()
        await writer.wait_closed()


async def test_mq_only_and_standard_http_client(mq):
    runtime, port = mq
    async with httpx.AsyncClient(
        base_url=f"http://127.0.0.1:{port}", trust_env=False, timeout=2
    ) as client:
        overview = await client.get("/api/overview?note=private-sample")
        assert overview.status_code == 200
        assert overview.json()["cluster_name"] == runtime.scenario.persona.name
        assert overview.headers["connection"] == "close"
        head = await client.head("/api/overview")
        assert head.status_code == 200 and not head.content
        assert head.headers["content-length"] == overview.headers["content-length"]
        assert (await client.get("/api/sessions")).status_code == 404
        assert (await client.post("/api/queues")).status_code == 405
    redis, memcached, status = runtime.protocols.status()
    assert not redis["running"] and not memcached["running"]
    assert status["running"] and status["port"] == port
    assert status["connections"] == status["commands"] == 4
    assert status["ceiling_hits"] == 1
    [session] = await runtime.sessions.list_recent()
    await runtime.sink.flush()
    events = await runtime.events.list_for_session(session.session_id)
    assert "private-sample" not in json.dumps(events)
    assert session.request_count == 0


async def test_invalid_frames_do_not_allocate_a_session(mq):
    runtime, port = mq
    response = await _exchange(
        port, b"GET / HTTP/1.1\r\nHost: local\r\nCookie: private-sample\r\n\r\n"
    )
    assert response.startswith(b"HTTP/1.1 400 ") and b"private-sample" not in response
    assert await runtime.sessions.list_recent() == []
    assert runtime.protocols.status()[2]["connections"] == 0


async def test_one_request_per_connection(mq):
    runtime, port = mq
    request = b"GET /api/queues HTTP/1.1\r\nHost: local\r\n\r\n"
    response = await _exchange(port, request + request)
    assert response.count(b"HTTP/1.1 200 OK") == 1
    assert runtime.protocols.status()[2]["commands"] == 1


async def test_three_adapters_share_http_actor_and_report_separate_counters(
    scenario, clock, unused_tcp_port_factory
):
    redis, cache, mq_port = (unused_tcp_port_factory() for _ in range(3))
    runtime = _runtime(scenario, clock, redis_port=redis, memcached_port=cache, mq_port=mq_port)
    await runtime.start()
    try:
        async with make_client(runtime, ip="127.0.0.1") as client:
            assert (await client.get("/healthz")).status_code == 200
        redis_data, cache_data, mq_data = await asyncio.gather(
            _exchange(redis, b"GET public:portal\r\nQUIT\r\n"),
            _exchange(cache, b"version\r\nget public:portal\r\nquit\r\n"),
            _exchange(mq_port, b"GET /api/overview HTTP/1.1\r\nHost: local\r\n\r\n"),
        )
        name = json.loads(mq_data.partition(b"\r\n\r\n")[2])["cluster_name"]
        assert name == scenario.persona.name
        assert name.encode() in redis_data and name.encode() in cache_data
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=create_admin_app(runtime)),
            base_url="http://admin.test",
            headers={"Authorization": "Bearer test-token"},
        ) as admin:
            status = (await admin.get("/api/protocols/status")).json()
        assert all(r["running"] and r["connections"] == 1 for r in status)
        assert {r["protocol"]: r["commands"] for r in status} == {
            "redis": 2,
            "memcached": 3,
            "mq": 1,
        }
        [session] = await runtime.sessions.list_recent()
        assert session.request_count == 1
        await runtime.sink.flush()
        events = await runtime.events.list_for_session(session.session_id)
        peers = [
            json.loads(e["payload_json"])
            for e in events
            if e["type"] == EventType.PROTOCOL_CONNECTED
        ]
        assert {p["protocol"] for p in peers} == {"redis", "memcached", "mq"}
        assert {p["actor_id"] for p in peers} == {session.actor_id}
    finally:
        await runtime.stop()
    assert not any(r["running"] for r in runtime.protocols.status())


async def test_last_port_collision_unwinds_both_caches(scenario, clock, unused_tcp_port_factory):
    with socket.socket() as occupied:
        occupied.bind(("127.0.0.1", 0))
        occupied.listen()
        redis, cache = unused_tcp_port_factory(), unused_tcp_port_factory()
        runtime = _runtime(
            scenario,
            clock,
            redis_port=redis,
            memcached_port=cache,
            mq_port=occupied.getsockname()[1],
        )
        with pytest.raises(OSError):
            await runtime.start()
        assert not any(row["running"] for row in runtime.protocols.status())
        assert runtime.bus.subscriber_count == 0
        for port in (redis, cache):
            with socket.socket() as rebound:
                rebound.bind(("127.0.0.1", port))
