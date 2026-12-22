"""Immutable telemetry event model and bounded non-blocking in-process EventBus."""

from __future__ import annotations

import asyncio
import uuid
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from mirage.core.types import EventType


class TelemetryEvent(BaseModel):
    model_config = ConfigDict(frozen=True)

    event_id: str = Field(default_factory=lambda: uuid.uuid4().hex)
    session_id: str | None = None
    ts: str
    type: EventType
    payload: dict[str, Any] = Field(default_factory=dict)


class EventBus:
    """In-process pub/sub bus with per-subscriber bounded queues.

    Publishing never blocks target request handling. When a subscriber queue is
    full, the oldest queued event is evicted (or the new event is dropped if
    eviction races) and ``dropped_count`` is incremented.
    """

    def __init__(self, max_queue_size: int = 8192) -> None:
        self._max_queue_size = max_queue_size
        self._subscribers: dict[asyncio.Queue[TelemetryEvent], frozenset[EventType] | None] = {}
        self.dropped_count: int = 0

    def subscribe(
        self, maxsize: int | None = None, *, types: frozenset[EventType] | None = None
    ) -> asyncio.Queue[TelemetryEvent]:
        queue: asyncio.Queue[TelemetryEvent] = asyncio.Queue(
            maxsize=maxsize if maxsize is not None else self._max_queue_size
        )
        self._subscribers[queue] = types
        return queue

    def unsubscribe(self, queue: asyncio.Queue[TelemetryEvent]) -> None:
        self._subscribers.pop(queue, None)

    def publish(self, event: TelemetryEvent) -> None:
        for queue, types in list(self._subscribers.items()):
            if types is not None and event.type not in types:
                continue
            try:
                queue.put_nowait(event)
            except asyncio.QueueFull:
                try:
                    queue.get_nowait()
                    queue.task_done()
                    queue.put_nowait(event)
                except (asyncio.QueueEmpty, asyncio.QueueFull):
                    pass
                self.dropped_count += 1

    @property
    def subscriber_count(self) -> int:
        return len(self._subscribers)
