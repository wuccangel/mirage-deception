"""Async event sink: drains the EventBus into SQLite in batches."""

from __future__ import annotations

import asyncio
import contextlib
import logging

from mirage.core.events import EventBus, TelemetryEvent
from mirage.storage.repos import EventRepo

log = logging.getLogger("mirage.telemetry")


class EventSink:
    def __init__(self, bus: EventBus, repo: EventRepo, batch_size: int = 100) -> None:
        self._bus = bus
        self._repo = repo
        self._batch_size = batch_size
        self._queue = bus.subscribe()
        self._task: asyncio.Task[None] | None = None

    def start(self) -> None:
        if self._task is None:
            self._task = asyncio.create_task(self._run(), name="mirage-event-sink")

    async def _run(self) -> None:
        while True:
            first = await self._queue.get()
            await self._write(self._drain(first))

    def _drain(self, first: TelemetryEvent) -> list[TelemetryEvent]:
        batch = [first]
        while len(batch) < self._batch_size:
            try:
                batch.append(self._queue.get_nowait())
            except asyncio.QueueEmpty:
                break
        return batch

    async def _write(self, batch: list[TelemetryEvent]) -> None:
        try:
            await self._repo.add_many(batch)
        except Exception:
            log.exception("failed to persist %d telemetry events", len(batch))

    async def flush(self) -> None:
        """Synchronously persist everything currently queued (used on shutdown / tests)."""
        while not self._queue.empty():
            await self._write(self._drain(self._queue.get_nowait()))

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            self._task = None
        await self.flush()
        self._bus.unsubscribe(self._queue)
