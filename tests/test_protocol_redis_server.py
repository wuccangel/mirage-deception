"""Exercise only our ephemeral loopback listener, never a configured external service."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager

import pytest

from mirage.core.types import ProtocolName
from mirage.protocols import redis_emu
from mirage.protocols.base import ProtocolContext, ProtocolCounters
from mirage.protocols.redis_emu import RedisAdapter
from mirage.protocols.resp import bulk


@pytest.fixture
async def listener(rt):
    context = ProtocolContext(
        ProtocolName.REDIS, rt.clock, rt.bus, rt.gateway.protocol_world, ProtocolCounters()
    )
    adapter = RedisAdapter()
    await adapter.start("127.0.0.1", 0, context)
    try:
        port = adapter._server.sockets[0].getsockname()[1]
        yield adapter, context, port
    finally:
        await adapter.stop()
        context.close()


@asynccontextmanager
async def _client(port):
    reader, writer = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port), 2)
    try:
        yield reader, writer
    finally:
        writer.close()
        await writer.wait_closed()


async def test_loopback_pipeline_and_quit(listener, rt):
    _, context, port = listener
    async with _client(port) as (reader, writer):
        writer.write(b"PING\r\n*2\r\n$3\r\nGET\r\n$13\r\npublic:portal\r\nQUIT\r\nPING\r\n")
        await writer.drain()
        data = await asyncio.wait_for(reader.read(), 2)
    assert data == b"+PONG\r\n" + bulk(rt.scenario.persona.name.encode()) + b"+OK\r\n"
    assert context.counters == ProtocolCounters(connections=1, commands=3)


async def test_invalid_frame_is_terminal_and_creates_no_world(listener, rt):
    _, context, port = listener
    async with _client(port) as (reader, writer):
        writer.write(b"*bad\r\nPING\r\n")
        await writer.drain()
        assert await asyncio.wait_for(reader.read(), 2) == b"-ERR invalid protocol frame\r\n"
    assert context.counters == ProtocolCounters()
    assert await rt.sessions.list_recent() == []


async def test_incomplete_frame_times_out(listener, monkeypatch):
    _, context, port = listener
    monkeypatch.setattr(redis_emu, "IO_TIMEOUT", 0.05)
    async with _client(port) as (reader, writer):
        writer.write(b"*1\r\n")
        await writer.drain()
        assert await asyncio.wait_for(reader.read(), 2) == b""
    assert context.counters == ProtocolCounters()


async def test_command_budget_closes_connection(listener, monkeypatch):
    _, context, port = listener
    monkeypatch.setattr(redis_emu, "MAX_COMMANDS", 2)
    async with _client(port) as (reader, writer):
        writer.write(b"PING\r\n" * 3)
        await writer.drain()
        assert await asyncio.wait_for(reader.read(), 2) == b"+PONG\r\n" * 2
    assert context.counters.commands == 2


async def test_concurrency_cap_and_shutdown_with_open_client(listener, monkeypatch):
    adapter, context, port = listener
    monkeypatch.setattr(redis_emu, "MAX_CLIENTS", 1)
    async with _client(port) as (reader, writer):
        writer.write(b"PING\r\n")
        await writer.drain()
        assert await asyncio.wait_for(reader.readline(), 2) == b"+PONG\r\n"
        async with _client(port) as (second, _):
            assert await asyncio.wait_for(second.read(), 2) == b""
        await asyncio.wait_for(adapter.stop(), 2)
        assert await asyncio.wait_for(reader.read(), 2) == b""
    assert not adapter._clients and adapter._server is None
    assert context.counters.connections == 1


async def test_refuses_non_loopback_before_binding(rt):
    context = ProtocolContext(
        ProtocolName.REDIS, rt.clock, rt.bus, rt.gateway.protocol_world, ProtocolCounters()
    )
    with pytest.raises(ValueError, match="loopback"):
        await RedisAdapter().start("0.0.0.0", 0, context)
