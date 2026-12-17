"""In-memory read-only Redis simulation: fixed data, denials and telemetry."""

import json

import pytest

from mirage.core.types import EventType, ProtocolName
from mirage.protocols.base import ProtocolContext, ProtocolCounters
from mirage.protocols.redis_emu import Reply, handle_command
from mirage.protocols.resp import bulk, bulk_array


@pytest.fixture
async def session(rt):
    context = ProtocolContext(
        ProtocolName.REDIS, rt.clock, rt.bus, rt.gateway.protocol_world, ProtocolCounters()
    )
    return await context.connect("127.0.0.1")


async def test_liveness_and_clean_quit(session):
    assert handle_command(session, (b"pIng",)) == Reply(b"+PONG\r\n")
    info = handle_command(session, (b"INFO",))
    assert info == handle_command(session, (b"info", b"server"))
    assert b"redis_mode:standalone" in info.data
    assert handle_command(session, (b"quit",)) == Reply(b"+OK\r\n", close=True)
    assert session.context.counters.commands == 4


async def test_keys_are_public_projections_only(session, rt):
    rt.scenario.persona.name = "示例门户"
    assert handle_command(session, (b"GET", b"public:portal")).data == bulk("示例门户".encode())
    assert handle_command(session, (b"HGETALL", b"public:health")).data == bulk_array(
        [b"status", b"ok", b"mode", b"read-only"]
    )
    assert handle_command(session, (b"GET", b"missing")).data == bulk(None)
    assert handle_command(session, (b"HGETALL", b"missing")).data == bulk_array([])
    assert handle_command(session, (b"GET", b"public:health")).data.startswith(b"-WRONGTYPE")
    assert handle_command(session, (b"HGETALL", b"public:portal")).data.startswith(b"-WRONGTYPE")
    assert session.context.counters.ceiling_hits == 0


@pytest.mark.parametrize("cmd", [b"GET", b"HGETALL", b"INFO", b"PING", b"QUIT"])
async def test_invalid_argument_counts_do_not_reflect_input(session, cmd):
    reply = handle_command(session, (cmd, b"unexpected", b"value"))
    assert not reply.close and reply.data == b"-ERR wrong number of arguments\r\n"


async def test_denied_requests_neither_mutate_nor_persist_arguments(rt, session):
    sid = session.world.session.session_id
    original = handle_command(session, (b"GET", b"public:portal"))
    for cmd in (b"SET", b"UNSUPPORTED", b"AUTH"):
        denied = handle_command(session, (cmd, b"public:portal", b"private-sample"))
        assert denied == Reply(b"-NOPERM operation not permitted\r\n")
    assert handle_command(session, (b"GET", b"public:portal")) == original
    assert not await rt.deltas.load(sid)
    assert not await rt.canaries.list_for_session(sid)
    await rt.sink.flush()
    events = await rt.events.list_for_session(sid)
    assert "private-sample" not in json.dumps(events)
    assert sum(row["type"] == EventType.PROTOCOL_CEILING_HIT for row in events) == 3
    assert session.context.counters == ProtocolCounters(connections=1, commands=5, ceiling_hits=3)
