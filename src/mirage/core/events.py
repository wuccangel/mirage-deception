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

    def __init__(self, max_queue_size: int = 2048) -> None:
        self._max_queue_size = max_queue_size
        self._subscribers: set[asyncio.Queue[TelemetryEvent]] = set()
        self.dropped_count: int = 0

    def subscribe(self, maxsize: int | None = None) -> asyncio.Queue[TelemetryEvent]:
        queue: asyncio.Queue[TelemetryEvent] = asyncio.Queue(
            maxsize=maxsize if maxsize is not None else self._max_queue_size
        )
        self._subscribers.add(queue)
        return queue

    def unsubscribe(self, queue: asyncio.Queue[TelemetryEvent]) -> None:
        self._subscribers.discard(queue)

    def publish(self, event: TelemetryEvent) -> None:
        for queue in list(self._subscribers):
            try:
                queue.put_nowait(event)
            except asyncio.QueueFull:
                try:
                    queue.get_nowait()
                    queue.put_nowait(event)
                except (asyncio.QueueEmpty, asyncio.QueueFull):
                    pass
                self.dropped_count += 1

    @property
    def subscriber_count(self) -> int:
        return len(self._subscribers)
