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
        self._subscribed = True
        self._task: asyncio.Task[None] | None = None
        self._progress = asyncio.Condition()
        self._stop_lock = asyncio.Lock()
        self._settled = 0
        self._in_flight = 0
        self.failed_events = 0

    def start(self) -> None:
        if self._task is not None:
            return
        if not self._subscribed:
            self._queue = self._bus.subscribe()
            self._subscribed = True
        self._task = asyncio.create_task(self._run(), name="mirage-event-sink")

    async def _run(self) -> None:
        while True:
            first = await self._queue.get()
            batch = self._drain(first)
            self._in_flight = len(batch)
            await self._write(batch)
            for _ in batch:
                self._queue.task_done()
            async with self._progress:
                self._settled += self._in_flight
                self._in_flight = 0
                self._progress.notify_all()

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
            self.failed_events += len(batch)
            log.exception("failed to persist %d telemetry events", len(batch))

    async def flush(self) -> None:
        """Wait for the current backlog and in-flight write, not future traffic."""
        if self._task is None and not self._queue.empty():
            self.start()
        async with self._progress:
            # Only the worker dequeues and writes. Snapshot before yielding so a
            # busy producer cannot keep a report reader waiting for an empty queue.
            target = self._settled + self._in_flight + self._queue.qsize()
            await self._progress.wait_for(lambda: self._settled >= target)

    async def stop(self) -> None:
        async with self._stop_lock:
            # Detach first so the barrier includes every remaining accepted event.
            self._bus.unsubscribe(self._queue)
            await self.flush()
            self._subscribed = False
            if self._task is not None:
                self._task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await self._task
                self._task = None
