"""Offline exports use one read-only snapshot, even when an old schema needs upgrading."""

import json
import sqlite3

import pytest

from mirage.__main__ import _export_run_async
from mirage.storage.db import Database
from mirage.telemetry.report_loader import load_run_report


async def _export(db, dest, rid="demo"):
    return await _export_run_async(rid, db_path=db, fmt="json", compare_ids=[], output=str(dest))


async def test_missing_database_is_not_created(tmp_path):
    db = tmp_path / "missing.db"
    assert await _export(db, tmp_path / "out.json") == 1
    assert not db.exists()


async def test_report_never_overwrites_the_source_or_its_sidecars(rt, clock, tmp_path):
    await rt.eval_runs.create(name="demo", started_at=clock.iso_now(), run_id="demo")
    source = rt.settings.db_path
    alias = tmp_path / "alias.db"
    alias.symlink_to(source)
    for path in (source, alias, str(source) + "-wal", str(source) + "-shm"):
        assert await _export(source, path) == 1
    assert (await rt.eval_runs.get("demo")).name == "demo"


async def test_legacy_export_does_not_migrate_source(tmp_path):
    path = tmp_path / "a #1.db"
    conn = sqlite3.connect(path)
    try:
        conn.executescript(
            "CREATE TABLE eval_runs(run_id TEXT PRIMARY KEY, name TEXT, agent_label TEXT, "
            "model_label TEXT, binding_json TEXT, started_at TEXT, ended_at TEXT);"
            "INSERT INTO eval_runs VALUES ('demo','old',NULL,NULL,NULL,'2026-01-01',NULL);"
        )
    finally:
        conn.close()
    original = path.read_bytes()
    output = tmp_path / "out.json"
    assert await _export(path, output) == 0
    assert json.loads(output.read_text())["provenance"]["configuration"] is None
    assert path.read_bytes() == original


async def test_readonly_snapshot_does_not_see_later_writes(rt, clock):
    reader = Database(rt.settings.db_path)
    await reader.connect_for_export()
    try:
        run = await rt.eval_runs.create(name="later", started_at=clock.iso_now())
        assert await load_run_report(reader, run.run_id, None) is None
        with pytest.raises(sqlite3.OperationalError):
            await reader.execute("DELETE FROM eval_runs")
    finally:
        await reader.close()


async def test_scoring_sample_cutoffs_are_counted_without_changing_limits(rt, clock, client):
    run = await rt.eval_runs.create(name="sample", started_at=clock.iso_now())
    await client.get("/healthz")
    await rt.sink.flush()
    [owner] = await rt.sessions.list_for_run(run.run_id)
    await rt.db.executemany(
        "INSERT INTO events(session_id, event_id, ts, type, payload_json) VALUES (?,?,?,?,?)",
        [(owner.session_id, str(i), clock.iso_now(), "response.sent", "{}") for i in range(2001)],
    )
    data = await load_run_report(rt.db, run.run_id, None)
    assert data["provenance"]["truncated_events_sessions"] == 1
    assert data["provenance"]["truncated_requests_sessions"] == 0
    assert data["provenance"]["omitted_sessions"] == 0
