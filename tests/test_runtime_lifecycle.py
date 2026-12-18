"""Runtime serialization, startup rollback and durable event draining on restart."""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock

import pytest

from mirage.config.settings import Settings
from mirage.core.events import TelemetryEvent
from mirage.core.types import EventType
from mirage.runtime import Runtime
from mirage.storage.db import Database


def _runtime(tmp_path, scenario, clock):
    return Runtime(
        Settings(
            db_path=tmp_path / "lifecycle.db",
            llm_enabled=False,
            protocols_enabled=False,
            _env_file=None,
        ),
        scenario,
        clock,
    )


async def test_concurrent_start_stop_and_restart_persist_each_event_once(
    tmp_path, scenario, clock, monkeypatch
):
    runtime = _runtime(tmp_path, scenario, clock)
    connect = AsyncMock(wraps=runtime.db.connect)
    close = AsyncMock(wraps=runtime.db.close)
    monkeypatch.setattr(runtime.db, "connect", connect)
    monkeypatch.setattr(runtime.db, "close", close)
    sent = []
    for cycle in range(2):
        await asyncio.gather(*(runtime.start() for _ in range(4)))
        try:
            assert connect.await_count == cycle + 1
            assert runtime.bus.subscriber_count == 1
            for _ in range(250):
                event = TelemetryEvent(ts=clock.iso_now(), type=EventType.RESPONSE_SENT)
                runtime.bus.publish(event)
                sent.append(event.event_id)
            # No explicit flush: normal shutdown must drain the final partial batch.
        finally:
            await asyncio.gather(*(runtime.stop() for _ in range(4)))
        assert close.await_count == cycle + 1
        assert runtime.bus.subscriber_count == 0
        assert runtime.sink.failed_events == runtime.bus.dropped_count == 0
    reader = Database(runtime.settings.db_path)
    await reader.connect()
    try:
        rows = await reader.fetchall("SELECT event_id FROM events ORDER BY id")
        assert [row["event_id"] for row in rows] == sent
    finally:
        await reader.close()


async def test_stop_waits_for_pending_startup(scenario, clock, monkeypatch):
    # This verifies task ordering, not filesystem latency. The test above covers disk durability.
    runtime = Runtime(
        Settings(db_path=":memory:", llm_enabled=False, protocols_enabled=False, _env_file=None),
        scenario,
        clock,
    )
    entered = asyncio.Event()
    release = asyncio.Event()
    start_adapters = runtime.protocols.start

    async def delayed_start():
        entered.set()
        await release.wait()
        await start_adapters()

    monkeypatch.setattr(runtime.protocols, "start", delayed_start)
    start = asyncio.create_task(runtime.start())
    stop = None
    try:
        await asyncio.wait_for(entered.wait(), 2)
        stop = asyncio.create_task(runtime.stop())
        await asyncio.sleep(0)
        assert not stop.done()
        assert runtime.bus.subscriber_count == 1
    finally:
        release.set()
        if stop is None:
            stop = asyncio.create_task(runtime.stop())
        await asyncio.wait_for(asyncio.gather(start, stop), 3)
    assert runtime.bus.subscriber_count == 0
    with pytest.raises(RuntimeError, match="not connected"):
        _ = runtime.db.conn


async def test_failed_start_releases_resources_and_can_retry(
    tmp_path, scenario, clock, monkeypatch
):
    runtime = _runtime(tmp_path, scenario, clock)
    with monkeypatch.context() as patch:
        patch.setattr(runtime.protocols, "start", AsyncMock(side_effect=RuntimeError("test")))
        with pytest.raises(RuntimeError, match="test"):
            await runtime.start()
    assert runtime.bus.subscriber_count == 0
    with pytest.raises(RuntimeError, match="not connected"):
        _ = runtime.db.conn
    await runtime.start()
    try:
        runtime.bus.publish(TelemetryEvent(ts=clock.iso_now(), type=EventType.RESPONSE_SENT))
        await runtime.sink.flush()
        assert await runtime.events.count() == 1
    finally:
        await runtime.stop()
