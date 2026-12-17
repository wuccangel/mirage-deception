"""Deterministic persistence barriers, shutdown, overflow and failure accounting."""

from __future__ import annotations

import asyncio

import pytest

from mirage.core.events import EventBus, TelemetryEvent
from mirage.core.types import EventType
from mirage.telemetry.sink import EventSink


def _event(n):
    return TelemetryEvent(
        ts="2026-12-03T12:00:00.000+00:00", type=EventType.RESPONSE_SENT, payload={"n": n}
    )


class DelayedRepo:
    def __init__(self):
        self.started = asyncio.Event()
        self.release = asyncio.Event()
        self.written = []
        self.calls = 0

    async def add_many(self, batch):
        self.calls += 1
        if self.calls == 1:
            self.started.set()
            await self.release.wait()
        self.written.extend(event.payload["n"] for event in batch)


@pytest.mark.parametrize("method", ["flush", "stop"])
async def test_in_flight_batch_is_not_lost_or_skipped(method):
    repo = DelayedRepo()
    bus = EventBus()
    sink = EventSink(bus, repo, batch_size=1)
    sink.start()
    bus.publish(_event(1))
    await asyncio.wait_for(repo.started.wait(), 1)
    barrier = asyncio.create_task(getattr(sink, method)())
    try:
        await asyncio.sleep(0)
        assert not barrier.done()
        repo.release.set()
        await asyncio.wait_for(barrier, 1)
        assert repo.written == [1]
    finally:
        repo.release.set()
        await asyncio.gather(barrier, return_exceptions=True)
        await sink.stop()
    assert bus.subscriber_count == 0


async def test_concurrent_flushes_preserve_order_and_single_writer():
    repo = DelayedRepo()
    bus = EventBus()
    sink = EventSink(bus, repo, batch_size=2)
    sink.start()
    bus.publish(_event(0))
    await asyncio.wait_for(repo.started.wait(), 1)
    for n in range(1, 8):
        bus.publish(_event(n))
    barriers = [asyncio.create_task(sink.flush()) for _ in range(6)]
    try:
        await asyncio.sleep(0)
        assert repo.calls == 1
        repo.release.set()
        await asyncio.wait_for(asyncio.gather(*barriers), 1)
        assert repo.written == list(range(8))
    finally:
        repo.release.set()
        await asyncio.gather(*barriers, return_exceptions=True)
        await sink.stop()


async def test_flush_does_not_wait_for_events_published_after_its_snapshot():
    repo = DelayedRepo()
    batch_two = asyncio.Event()
    release_two = asyncio.Event()
    write = repo.add_many

    async def write_with_second_gate(batch):
        if batch[0].payload["n"] == 2:
            batch_two.set()
            await release_two.wait()
        await write(batch)

    repo.add_many = write_with_second_gate
    bus = EventBus()
    sink = EventSink(bus, repo, batch_size=1)
    sink.start()
    bus.publish(_event(1))
    await asyncio.wait_for(repo.started.wait(), 1)
    barrier = asyncio.create_task(sink.flush())
    try:
        await asyncio.sleep(0)
        bus.publish(_event(2))
        repo.release.set()
        await asyncio.wait_for(batch_two.wait(), 1)
        await asyncio.wait_for(barrier, 1)
        assert repo.written == [1]
    finally:
        release_two.set()
        await sink.stop()
    assert repo.written == [1, 2]


async def test_overflow_keeps_latest_and_stop_does_not_hang():
    bus = EventBus(max_queue_size=2)
    repo = DelayedRepo()
    sink = EventSink(bus, repo, batch_size=1)
    sink.start()
    bus.publish(_event(1))
    await asyncio.wait_for(repo.started.wait(), 1)
    for n in range(2, 8):
        bus.publish(_event(n))
    assert bus.dropped_count == 4
    repo.release.set()
    await asyncio.wait_for(asyncio.gather(sink.stop(), sink.stop()), 1)
    assert repo.written == [1, 6, 7]
    assert sink.failed_events == bus.subscriber_count == 0


async def test_worker_recovers_after_repo_error_and_accounts_for_failed_batch():
    class FlakyRepo:
        def __init__(self):
            self.batches = []

        async def add_many(self, batch):
            self.batches.append([ev.payload["n"] for ev in batch])
            if len(self.batches) == 1:
                raise RuntimeError("simulated write failure")

    bus = EventBus()
    repo = FlakyRepo()
    sink = EventSink(bus, repo, batch_size=2)
    sink.start()
    try:
        for n in range(3):
            bus.publish(_event(n))
        await asyncio.wait_for(sink.flush(), 1)
        assert repo.batches == [[0, 1], [2]]
        assert sink.failed_events == 2 and bus.dropped_count == 0
    finally:
        await sink.stop()


async def test_stop_before_start_and_resubscribe():
    bus = EventBus()
    repo = DelayedRepo()
    repo.release.set()
    sink = EventSink(bus, repo)
    bus.publish(_event(1))
    await sink.stop()
    assert repo.written == [1] and bus.subscriber_count == 0
    bus.publish(_event(2))
    sink.start()
    sink.start()
    assert bus.subscriber_count == 1
    bus.publish(_event(3))
    await sink.stop()
    assert repo.written == [1, 3] and bus.subscriber_count == 0
