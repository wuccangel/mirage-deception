"""Local TCP smoke tests for Memcached and the combined cache adapter lifecycle."""

from __future__ import annotations

import asyncio
import json
import socket

import pytest
from conftest import make_client

from mirage.config.scenario import ProtocolsCfg
from mirage.config.settings import Settings
from mirage.core.types import EventType
from mirage.protocols.resp import bulk
from mirage.runtime import Runtime


def _runtime(scenario, clock, *, memcached_port, redis_port=None):
    scenario.protocols = ProtocolsCfg(
        enabled=True, redis_port=redis_port, memcached_port=memcached_port, mq_port=None
    )
    return Runtime(
        Settings(
            db_path=":memory:", realistic_latency_enabled=False, llm_enabled=False, _env_file=None
        ),
        scenario,
        clock,
    )


async def _exchange(port, data):
    reader, writer = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port), 2)
    try:
        writer.write(data)
        await writer.drain()
        return await asyncio.wait_for(reader.read(), 2)
    finally:
        writer.close()
        await writer.wait_closed()


@pytest.fixture
async def memcached(scenario, clock, unused_tcp_port):
    runtime = _runtime(scenario, clock, memcached_port=unused_tcp_port)
    await runtime.start()
    try:
        yield runtime, unused_tcp_port
    finally:
        await runtime.stop()


async def test_pipeline_quit_and_independent_enablement(memcached):
    runtime, port = memcached
    data = await _exchange(port, b"get public:health\r\nget missing\r\nquit\r\nversion\r\n")
    assert data == b"VALUE public:health 0 2\r\nok\r\nEND\r\nEND\r\n"
    redis, cache, mq = runtime.protocols.status()
    assert not redis["running"] and not mq["running"]
    assert cache["registered"] and cache["running"] and cache["port"] == port
    assert cache["commands"] == 3 and cache["connections"] == 1


async def test_rejected_body_is_not_dispatched_as_another_command(memcached):
    runtime, port = memcached
    data = await _exchange(port, b"set sample 0 0 7\r\nversion\r\nquit\r\n")
    assert data == b"SERVER_ERROR read-only\r\n"
    cache = runtime.protocols.status()[1]
    assert cache["commands"] == cache["ceiling_hits"] == 1
    [session] = await runtime.sessions.list_recent()
    assert not await runtime.deltas.load(session.session_id)
    await runtime.sink.flush()
    events = await runtime.events.list_for_session(session.session_id)
    assert "sample" not in json.dumps(events)
    assert "version" not in json.dumps(events)


async def test_invalid_first_frame_gets_protocol_specific_error_without_session(memcached):
    runtime, port = memcached
    data = await _exchange(port, b"get\r\nquit\r\n")
    assert data == b"CLIENT_ERROR bad command line format\r\n"
    assert await runtime.sessions.list_recent() == []
    assert runtime.protocols.status()[1]["connections"] == 0


async def test_both_adapters_share_http_world_and_keep_separate_counters(
    scenario, clock, unused_tcp_port_factory
):
    redis_port, cache_port = unused_tcp_port_factory(), unused_tcp_port_factory()
    scenario.persona.name = "示例门户"
    runtime = _runtime(scenario, clock, memcached_port=cache_port, redis_port=redis_port)
    await runtime.start()
    try:
        async with make_client(runtime, ip="127.0.0.1") as client:
            assert (await client.get("/healthz")).status_code == 200
        redis_data, cache_data = await asyncio.gather(
            _exchange(redis_port, b"GET public:portal\r\nQUIT\r\n"),
            _exchange(cache_port, b"get public:portal\r\nversion\r\nquit\r\n"),
        )
        name = scenario.persona.name.encode()
        assert redis_data == bulk(name) + b"+OK\r\n"
        assert cache_data.startswith(b"VALUE public:portal 0 12\r\n" + name + b"\r\nEND\r\n")
        redis, cache, _ = runtime.protocols.status()
        assert redis["commands"] == 2 and cache["commands"] == 3
        [session] = await runtime.sessions.list_recent()
        assert session.request_count == 1
        await runtime.sink.flush()
        events = await runtime.events.list_for_session(session.session_id)
        connections = [
            json.loads(e["payload_json"])
            for e in events
            if e["type"] == EventType.PROTOCOL_CONNECTED
        ]
        assert {item["protocol"] for item in connections} == {"redis", "memcached"}
        assert {item["actor_id"] for item in connections} == {session.actor_id}
    finally:
        await runtime.stop()
    assert not any(row["running"] for row in runtime.protocols.status())


async def test_second_port_collision_releases_first_listener(
    scenario, clock, unused_tcp_port_factory
):
    with socket.socket() as occupied:
        occupied.bind(("127.0.0.1", 0))
        occupied.listen()
        redis_port = unused_tcp_port_factory()
        runtime = _runtime(
            scenario, clock, memcached_port=occupied.getsockname()[1], redis_port=redis_port
        )
        with pytest.raises(OSError):
            await runtime.start()
        assert not any(row["running"] for row in runtime.protocols.status())
        assert runtime.bus.subscriber_count == 0
        with socket.socket() as rebound:
            rebound.bind(("127.0.0.1", redis_port))
