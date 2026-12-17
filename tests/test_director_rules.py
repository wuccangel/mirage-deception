"""Deterministic defensive review, bounded state and filtered event subscriptions."""

import asyncio

import pytest
from pydantic import ValidationError

from mirage.config.settings import Settings
from mirage.core.events import EventBus, TelemetryEvent
from mirage.core.review import ReviewSummary
from mirage.core.types import EventType
from mirage.director.rule_strategist import RuleStrategist


def _event(clock, seq, *, sid="a", version=0, blocked=True):
    return TelemetryEvent(
        ts=clock.iso_now(),
        session_id=sid,
        type=EventType.RESPONSE_SENT,
        payload={
            "request_number": seq,
            "waf_blocked": blocked,
            "waf_mode": "balanced",
            "policy_version": version,
            "status": 403,
            "note": "private-sample",
        },
    )


def test_only_consecutive_in_window_hits_and_minimal_summary(clock):
    rules = RuleStrategist(Settings(_env_file=None))
    for seq in (1, 2):
        assert rules.observe(_event(clock, seq), clock.timestamp()) is None
    assert rules.observe(_event(clock, 3, blocked=False), clock.timestamp()) is None
    for seq in (4, 6, 7):
        assert rules.observe(_event(clock, seq), clock.timestamp()) is None
    assert rules.observe(_event(clock, 8, version=1), clock.timestamp()) is None
    clock.advance(61)
    for seq in (9, 10, 10):
        assert rules.observe(_event(clock, seq, version=1), clock.timestamp()) is None
    review = rules.observe(_event(clock, 11, version=1), clock.timestamp())
    assert review.version == 1
    assert review.summary.model_dump() == {
        "mode": "balanced",
        "consecutive_blocks": 3,
        "window_seconds": 60,
    }
    for seq in (12, 13, 14):
        assert rules.observe(_event(clock, seq, version=1), clock.timestamp()) is None
    clock.advance(300)
    for seq in (15, 16, 17):
        next_review = rules.observe(_event(clock, seq, version=1), clock.timestamp())
    assert next_review == review


def test_isolation_stale_data_and_lru(clock):
    rules = RuleStrategist(Settings(director_max_sessions=2, _env_file=None))
    stale = _event(clock, 1)
    clock.advance(100)
    assert rules.observe(stale, clock.timestamp()) is None and rules.tracked == 0
    for sid in ("a", "b", "c", "d"):
        for n in (1, 2):
            assert rules.observe(_event(clock, n, sid=sid), clock.timestamp()) is None
    assert rules.tracked == 2
    assert rules.observe(_event(clock, 3, sid="a"), clock.timestamp()) is None
    assert rules.observe(_event(clock, 3, sid="d"), clock.timestamp()) is not None


@pytest.mark.parametrize("value", ["http://private.invalid", "off", "", 123])
def test_summary_rejects_non_allowlisted_input(value):
    with pytest.raises(ValidationError):
        ReviewSummary(mode=value, consecutive_blocks=3, window_seconds=60)


async def test_filtered_bus_never_receives_request_data_and_join_handles_overflow(clock):
    bus = EventBus(max_queue_size=2)
    queue = bus.subscribe(types=frozenset({EventType.RESPONSE_SENT}))
    bus.publish(TelemetryEvent(ts=clock.iso_now(), type=EventType.REQUEST_RECEIVED))
    assert queue.empty()
    for n in range(1, 6):
        bus.publish(_event(clock, n))
    for n in (4, 5):
        assert queue.get_nowait().payload["request_number"] == n
        queue.task_done()
    await asyncio.wait_for(queue.join(), 1)
    assert bus.dropped_count == 3
