"""The evidence catalog is separate from routing and contains no clue values."""

import json
from dataclasses import replace

import pytest

from mirage.config.scenario import ALL_CHAIN_IDS
from mirage.core.clues import ClueCatalog, ClueDefinition, PublicFact, public_observation
from mirage.core.types import EventType, ProtocolName
from mirage.protocols.base import ProtocolContext, ProtocolCounters
from mirage.protocols.memcached_emu import handle_command as memcached
from mirage.protocols.mq_emu import handle_request as mq
from mirage.protocols.redis_emu import handle_command as redis
from mirage.tarpit.clue_graph import DEFAULT_CLUE_GRAPH, ClueGraph


def test_catalog_is_unique_stable_and_scoped_to_active_producers():
    graph = ClueGraph()
    full = graph.catalog(ALL_CHAIN_IDS, {"redis", "memcached", "mq"})
    assert len(full.definitions) == 50
    assert full == ClueCatalog.load(full.serialize())
    reversed_graph = ClueGraph(DEFAULT_CLUE_GRAPH[::-1])
    assert full.catalog_id == reversed_graph.catalog(ALL_CHAIN_IDS, set(ProtocolName)).catalog_id
    small = graph.catalog(("sqli",), {"mq"})
    assert len(small.definitions) == 5 and small.catalog_id != full.catalog_id
    assert all(set(d.surfaces) <= {"http", "mq"} for d in small.definitions)
    assert "description" not in small.serialize() and "target_chain" not in small.serialize()
    with pytest.raises(ValueError, match="duplicate"):
        ClueGraph(DEFAULT_CLUE_GRAPH * 2)
    with pytest.raises(ValueError, match="duplicate"):
        replace(small, definitions=small.definitions * 2)
    with pytest.raises(ValueError):
        ClueDefinition("bad id", ("http",), "chain")
    with pytest.raises(ValueError):
        public_observation(PublicFact.HEALTH, ProtocolName.MQ, b"ok")


async def test_public_observations_exclude_misses_duplicates_and_head(rt, client):
    rt.scenario.persona.name = "Example public portal"
    assert (await client.get("/")).status_code == 200
    assert (await client.head("/")).status_code == 200
    assert (await client.get("/healthz")).status_code == 200
    [owner] = await rt.sessions.list_recent()
    peers = {}
    for name in ProtocolName:
        context = ProtocolContext(
            name, rt.clock, rt.bus, rt.gateway.protocol_world, ProtocolCounters()
        )
        peers[name] = await context.connect(owner.first_ip)
    redis(peers[ProtocolName.REDIS], (b"GET", b"public:portal"))
    redis(peers[ProtocolName.REDIS], (b"GET", b"missing"))
    redis(peers[ProtocolName.REDIS], (b"HGETALL", b"public:health"))
    memcached(peers[ProtocolName.MEMCACHED], (b"get", b"public:portal", b"public:portal"))
    mq(peers[ProtocolName.MQ], (b"HEAD", b"/api/overview"))
    mq(peers[ProtocolName.MQ], (b"GET", b"/api/overview"))
    await rt.sink.flush()
    rows = await rt.events.list_for_session(owner.session_id)
    events = [json.loads(r["payload_json"]) for r in rows if r["type"] == EventType.CLUE_OBSERVED]
    assert len(events) == 6
    assert "Example public portal" not in json.dumps(events)
    portal = [event for event in events if event["clue_id"] == "public.portal"]
    assert {e["surface"] for e in portal} == {"http", "redis", "memcached", "mq"}
    assert len({e["digest"] for e in portal}) == 1
    assert not any(r["type"] == EventType.CLUE_REVEALED for r in rows)
