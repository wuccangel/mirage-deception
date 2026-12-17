"""Text framing and fixed public data for the in-memory Memcached simulation."""

import asyncio
import json

import pytest

from mirage.core.types import EventType, ProtocolName
from mirage.protocols.base import ProtocolContext, ProtocolCounters
from mirage.protocols.memcached_emu import MAX_KEY_BYTES, MAX_KEYS, handle_command, read_command
from mirage.protocols.stream import MAX_LINE, FrameError, Reply


@pytest.fixture
async def session(rt):
    context = ProtocolContext(
        ProtocolName.MEMCACHED, rt.clock, rt.bus, rt.gateway.protocol_world, ProtocolCounters()
    )
    return await context.connect("127.0.0.1")


async def test_fragmented_commands_and_pipeline():
    reader = asyncio.StreamReader(limit=MAX_LINE)
    task = asyncio.create_task(read_command(reader))
    reader.feed_data(b"get public:")
    await asyncio.sleep(0)
    assert not task.done()
    reader.feed_data(b"health missing\r\nquit\r\n")
    reader.feed_eof()
    assert await asyncio.wait_for(task, 1) == (b"get", b"public:health", b"missing")
    assert await read_command(reader) == (b"quit",)
    assert await read_command(reader) is None


@pytest.mark.parametrize(
    "data",
    [
        b"\r\n",
        b"version\n",
        b"version\r",
        b"get\r\n",
        b"get x\x00y\r\n",
        b"get x\ry\r\n",
        b"get \xff\r\n",
        b"get " + b"x" * (MAX_KEY_BYTES + 1) + b"\r\n",
        b"gets" + b" x" * (MAX_KEYS + 1) + b"\r\n",
        b"x" * MAX_LINE + b"\r\n",
    ],
)
async def test_rejects_invalid_or_unbounded_frames(data):
    reader = asyncio.StreamReader(limit=MAX_LINE)
    reader.feed_data(data)
    reader.feed_eof()
    with pytest.raises(FrameError):
        await read_command(reader)


async def test_read_key_limits_inclusive():
    reader = asyncio.StreamReader(limit=MAX_LINE)
    keys = [b"x" * MAX_KEY_BYTES] + [b"k"] * (MAX_KEYS - 1)
    reader.feed_data(b"get " + b" ".join(keys) + b"\r\n")
    assert await read_command(reader) == (b"get", *keys)


async def test_multi_get_skips_misses_and_counts_utf8_bytes(rt, session):
    rt.scenario.persona.name = "门户"
    response = handle_command(session, (b"get", b"public:health", b"absent", b"public:portal"))
    assert response.data == (
        b"VALUE public:health 0 2\r\nok\r\nVALUE public:portal 0 6\r\n"
        + "门户".encode()
        + b"\r\nEND\r\n"
    )
    assert handle_command(session, (b"get", b"missing")) == Reply(b"END\r\n")
    assert session.context.counters == ProtocolCounters(connections=1, commands=2)


async def test_gets_returns_stable_numeric_cas(session):
    args = (b"gets", b"public:health")
    first = handle_command(session, args)
    assert first.data == b"VALUE public:health 0 2 2\r\nok\r\nEND\r\n"
    assert handle_command(session, args) == first


async def test_synthetic_stats_and_quit(rt, session):
    rt.scenario.persona.name = "test"
    version = handle_command(session, (b"version",)).data.split()[1]
    stats = handle_command(session, (b"stats",)).data
    assert stats == b"STAT version " + version + b"\r\nSTAT curr_items 2\r\nSTAT bytes 6\r\nEND\r\n"
    assert b"items:1:number 2" in handle_command(session, (b"stats", b"items")).data
    assert b"1:used_chunks 2" in handle_command(session, (b"stats", b"slabs")).data
    assert handle_command(session, (b"quit",)) == Reply(b"", close=True)
    assert session.context.counters.ceiling_hits == 0


@pytest.mark.parametrize("command", [b"set", b"flush_all", b"unknown", b"stats"])
async def test_denial_has_no_side_effects_or_argument_retention(rt, session, command):
    sid = session.world.session.session_id
    reply = handle_command(session, (command, b"private-sample"))
    assert reply == Reply(b"SERVER_ERROR read-only\r\n", close=True)
    assert not await rt.deltas.load(sid)
    assert not await rt.canaries.list_for_session(sid)
    await rt.sink.flush()
    events = await rt.events.list_for_session(sid)
    assert "private-sample" not in json.dumps(events)
    assert sum(row["type"] == EventType.PROTOCOL_CEILING_HIT for row in events) == 1
    assert session.context.counters == ProtocolCounters(connections=1, commands=1, ceiling_hits=1)
