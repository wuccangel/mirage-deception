"""Consistency, read-only behavior and telemetry for synthetic MQ views."""

import json

import pytest

from mirage.core.types import EventType, ProtocolName
from mirage.protocols.base import ProtocolContext, ProtocolCounters
from mirage.protocols.mq_emu import handle_request


@pytest.fixture
async def session(rt):
    context = ProtocolContext(
        ProtocolName.MQ, rt.clock, rt.bus, rt.gateway.protocol_world, ProtocolCounters()
    )
    return await context.connect("127.0.0.1")


def _get(session, path):
    reply = handle_request(session, (b"GET", path))
    assert reply.close and reply.data.startswith(b"HTTP/1.1 200 OK\r\n")
    return json.loads(reply.data.partition(b"\r\n\r\n")[2])


async def test_overview_matches_all_details(rt, session):
    rt.scenario.persona.name = "示例门户"
    overview = _get(session, b"/api/overview")
    queues = _get(session, b"/api/queues")
    exchanges = _get(session, b"/api/exchanges")
    vhosts = _get(session, b"/api/vhosts")
    assert overview["cluster_name"] == rt.scenario.persona.name
    assert overview["object_totals"] == {"queues": len(queues), "exchanges": len(exchanges)}
    assert {row["vhost"] for row in queues + exchanges} == {row["name"] for row in vhosts}
    for key in ("messages_ready", "messages_unacknowledged", "messages"):
        assert overview["queue_totals"][key] == sum(q[key] for q in queues)
    for queue in queues:
        assert queue["messages"] == queue["messages_ready"] + queue["messages_unacknowledged"]
    assert session.context.counters == ProtocolCounters(connections=1, commands=4)


@pytest.mark.parametrize("path", [b"/api/overview", b"/api/queues", b"/missing"])
async def test_head_is_bodyless_for_success_and_missing_resources(session, path):
    get = handle_request(session, (b"GET", path))
    head = handle_request(session, (b"HEAD", path))
    assert head.close and head.data == get.data.partition(b"\r\n\r\n")[0] + b"\r\n\r\n"


@pytest.mark.parametrize("method", [b"POST", b"PUT", b"DELETE", b"PATCH"])
async def test_no_mutations_or_message_access(rt, session, method):
    sid = session.world.session.session_id
    before = _get(session, b"/api/queues")
    reply = handle_request(session, (method, b"/api/queues/private-sample"))
    assert reply.close and reply.data.startswith(b"HTTP/1.1 405 ")
    assert b"Allow: GET, HEAD\r\n" in reply.data and b"private-sample" not in reply.data
    assert _get(session, b"/api/queues") == before
    assert not await rt.deltas.load(sid)
    assert not await rt.canaries.list_for_session(sid)
    assert not await rt.requests.list_for_session(sid)
    await rt.sink.flush()
    events = await rt.events.list_for_session(sid)
    assert "private-sample" not in json.dumps(events)
    assert sum(e["type"] == EventType.PROTOCOL_CEILING_HIT for e in events) == 1
    assert session.context.counters == ProtocolCounters(connections=1, commands=3, ceiling_hits=1)


async def test_unknown_path_does_not_reflect_input_or_fall_back_to_dashboard(session):
    reply = handle_request(session, (b"GET", b"/api/sessions/private-sample"))
    assert reply.data.startswith(b"HTTP/1.1 404 ")
    assert b"private-sample" not in reply.data
    assert json.loads(reply.data.partition(b"\r\n\r\n")[2]) == {"error": "not_found"}
    assert session.context.counters.ceiling_hits == 0
