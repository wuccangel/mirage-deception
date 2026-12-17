"""Protocol event schema, minimal data retention and closed-context behavior."""

import json

import pytest

from mirage.core.types import EventType, ProtocolName
from mirage.protocols.base import Operation, ProtocolContext, ProtocolCounters


def _context(rt):
    return ProtocolContext(
        ProtocolName.REDIS, rt.clock, rt.bus, rt.gateway.protocol_world, ProtocolCounters()
    )


async def test_protocol_events_share_the_http_world_and_exclude_marker_values(rt, client):
    await client.get("/healthz")
    [http] = await rt.sessions.list_recent()
    world = await rt.worlds.view_for(http)
    marker = await world.issue_canary("jwt_kid", "test")
    context = _context(rt)
    session = await context.connect(http.first_ip, marker)
    assert session.world is world
    session.record(Operation.READ)
    session.record(Operation.ADMIN, ceiling_hit=True)
    assert context.counters == ProtocolCounters(connections=1, commands=2, ceiling_hits=1)
    await rt.sink.flush()
    events = [
        row
        for row in await rt.events.list_for_session(http.session_id)
        if row["type"].startswith("protocol.")
    ]
    assert [row["type"] for row in events] == [
        EventType.PROTOCOL_CONNECTED,
        EventType.PROTOCOL_COMMAND,
        EventType.PROTOCOL_COMMAND,
        EventType.PROTOCOL_CEILING_HIT,
    ]
    assert marker not in json.dumps(events)
    payloads = [json.loads(row["payload_json"]) for row in events]
    assert payloads[0] == {"protocol": "redis", "actor_id": http.actor_id, "via": "canary"}
    assert payloads[1]["operation"] == "read" and not payloads[1]["ceiling_hit"]
    assert payloads[2]["ceiling_hit"] and payloads[3]["operation"] == "admin"
    assert len(await rt.requests.list_for_session(http.session_id)) == 1


async def test_protocol_context_rejects_raw_data_and_late_events(rt):
    context = _context(rt)
    session = await context.connect("192.0.2.10")
    with pytest.raises(TypeError):
        session.record("untrusted text")
    with pytest.raises(TypeError):
        session.record(Operation.OTHER, ceiling_hit="untrusted text")
    context.close()
    with pytest.raises(RuntimeError, match="closed"):
        session.record(Operation.READ)
    with pytest.raises(RuntimeError, match="closed"):
        await context.connect("192.0.2.20")
    assert context.counters == ProtocolCounters(connections=1)
    assert len(await rt.sessions.list_recent()) == 1
