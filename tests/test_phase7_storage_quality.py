"""Storage failure isolation for P7 telemetry and policy decisions."""

import asyncio
import sqlite3

import pytest

from mirage.storage.db import Database


async def test_failed_batch_does_not_leak_into_next_commit(rt):
    sql = "INSERT INTO events(event_id,ts,type,payload_json) VALUES (?,?,?,?)"
    event = ("first", rt.clock.iso_now(), "job.created", "{}")
    with pytest.raises(sqlite3.IntegrityError):
        await rt.db.executemany(sql, [event, (None, *event[1:])])
    assert not rt.db.conn.in_transaction
    assert await rt.events.count() == 0
    await rt.db.execute(sql, ("independent", *event[1:]))
    [row] = await rt.db.fetchall("SELECT event_id FROM events")
    assert row["event_id"] == "independent"


async def test_cancelled_write_before_commit_is_rolled_back(rt, monkeypatch):
    entered = asyncio.Event()

    async def pause():
        entered.set()
        await asyncio.Event().wait()

    with monkeypatch.context() as patch:
        patch.setattr(rt.db.conn, "commit", pause)
        task = asyncio.create_task(rt.db.execute("DELETE FROM clue_catalogs"))
        await asyncio.wait_for(entered.wait(), 2)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    assert not rt.db.conn.in_transaction
    assert await rt.db.fetchone("SELECT 1 FROM clue_catalogs") is not None


async def test_failed_migration_always_closes_worker(tmp_path, monkeypatch):
    db = Database(tmp_path / "test.db")

    async def fail_migration():
        raise RuntimeError("migration interrupted")

    with monkeypatch.context() as patch:
        patch.setattr(db, "_migrate_columns", fail_migration)
        with pytest.raises(RuntimeError, match="migration interrupted"):
            await db.connect()
    with pytest.raises(RuntimeError, match="not connected"):
        _ = db.conn
    await db.connect()
    await db.close()
