"""Session catalog snapshots, administrative lifecycle and evidence integrity."""

import asyncio
import json
import sqlite3

from conftest import make_client

from mirage.core.clues import PublicFact, public_observation
from mirage.core.events import TelemetryEvent
from mirage.core.types import EventType
from mirage.storage.clues import ClueRepo
from mirage.storage.db import Database
from mirage.telemetry.clues import session_clues


async def _owner(rt, client):
    response = await client.get("/healthz")
    return response.cookies[rt.gateway.stitcher.cookie_name]


def _item(result, key):
    return next(item for item in result["items"] if item["clue_id"] == key)


async def test_existing_sessions_migrate_without_inventing_catalog_membership(tmp_path):
    path = tmp_path / "legacy.db"
    old = sqlite3.connect(path)
    try:
        old.executescript(
            "CREATE TABLE sessions(session_id TEXT PRIMARY KEY,actor_id TEXT,run_id TEXT,"
            "created_at TEXT,first_ip TEXT,last_seen TEXT,fingerprint TEXT);"
            "INSERT INTO sessions VALUES ('legacy','actor',NULL,'2026-01-01',NULL,NULL,NULL);"
        )
    finally:
        old.close()
    for _ in range(2):
        db = Database(path)
        await db.connect()
        try:
            scope = await ClueRepo(db).scope("legacy")
            assert scope["catalog"] is scope["expires_at"] is None
        finally:
            await db.close()


async def test_snapshot_survives_reopen_and_legacy_has_no_denominator(rt, client, clock):
    sid = await _owner(rt, client)
    await rt.sink.flush()
    first = await session_clues(rt.clues, sid, clock.now())
    assert first["registered"] > 2 and first["direct"] == first["observed"] == 1
    assert first["coverage"] == round(1 / first["registered"], 4)
    assert _item(first, "public.health")["state"] == "observed"
    assert _item(first, "public.portal")["state"] == "registered"
    rt.sessions.clue_catalog_id = await rt.clues.register(
        rt.orchestrator.clue_graph.catalog((), set())
    )
    second = Database(rt.settings.db_path)
    await second.connect()
    try:
        assert await session_clues(ClueRepo(second), sid, clock.now()) == first
    finally:
        await second.close()
    await rt.db.execute("UPDATE sessions SET clue_catalog_id=NULL WHERE session_id=?", (sid,))
    legacy = await session_clues(rt.clues, sid, clock.now())
    assert not legacy["available"] and legacy["coverage"] is None
    assert legacy["unmatched_observations"] == 1


async def test_revoke_once_expiry_is_scoped_and_never_deletes_history(rt, client, clock):
    sid = await _owner(rt, client)
    async with make_client(rt, ip="192.0.2.20") as second:
        other = await _owner(rt, second)
    await rt.sink.flush()
    results = await asyncio.gather(
        *(rt.clues.revoke(sid, "public.health", clock.iso_now()) for _ in range(10))
    )
    assert sum(results) == 1
    assert not await rt.clues.revoke(sid, "not-registered", clock.iso_now())
    assert not await rt.clues.revocations(other)
    clock.advance(86400)
    summary = await session_clues(rt.clues, sid, clock.now())
    assert _item(summary, "public.health")["state"] == "revoked"
    assert _item(summary, "public.portal")["state"] == "expired"
    assert not await rt.clues.revoke(sid, "public.portal", clock.iso_now())
    assert summary["observed"] == 1
    assert (await client.get("/healthz")).json() == {"status": "ok"}


async def test_ledger_audit_alerts_and_invalid_events_are_redacted(rt, client, clock):
    sid = await _owner(rt, client)
    await rt.sink.flush()
    await rt.facts.put_if_absent(sid, "clue", "reports_col_count", "private-sample", "test")
    frame = TelemetryEvent(
        ts=clock.iso_now(),
        session_id=sid,
        type=EventType.CLUE_REVEALED,
        payload={"clue_id": "table_reports", "chain": "abandon_drop"},
    )
    await rt.events.add_many([frame, frame])
    for kind in (EventType.CANARY_ISSUED, EventType.CANARY_REUSED, EventType.CLUE_OBSERVED):
        rt.bus.publish(
            TelemetryEvent(
                ts=clock.iso_now(),
                session_id=sid,
                type=kind,
                payload={"clue_id": "private-sample", "note": "private-sample"},
            )
        )
    await rt.sink.flush()
    data = await session_clues(rt.clues, sid, clock.now())
    assert _item(data, "table_reports")["issues"] == ["missing_fact"]
    assert _item(data, "table_reports")["observations"] == 1
    assert _item(data, "reports_col_count")["issues"] == ["missing_observation"]
    assert data["inconsistent"] == 2 and data["unmatched_observations"] == 1
    assert data["direct"] == 1 and data["observed"] == 2
    assert data["canary_events"] == {"issued": 1, "reused": 1}
    assert "private-sample" not in json.dumps(data)


async def test_cross_protocol_conflict_and_repeat_counts(rt, client, clock):
    catalog = rt.orchestrator.clue_graph.catalog((), {"redis"}, 60)
    rt.sessions.clue_catalog_id = await rt.clues.register(catalog)
    sid = await _owner(rt, client)
    clock.advance(1)
    for _ in range(2):
        rt.bus.publish(
            TelemetryEvent(
                ts=clock.iso_now(),
                session_id=sid,
                type=EventType.CLUE_OBSERVED,
                payload=public_observation(PublicFact.HEALTH, "redis", b"different"),
            )
        )
    await rt.sink.flush()
    data = await session_clues(rt.clues, sid, clock.now())
    assert data["cross_protocol"] == data["inconsistent"] == 1
    health = _item(data, "public.health")
    assert health["surfaces"] == {"redis": 2, "http": 1}
    assert health["issues"] == ["value_conflict"] and health["observations"] == 3
    assert health["first_at"] < health["last_at"] == clock.iso_now()
    assert "digest" not in json.dumps(data)
