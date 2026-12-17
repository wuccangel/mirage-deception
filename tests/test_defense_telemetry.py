"""Dashboard metrics use persisted, scoped events, never raw traffic or sampled lists."""

import json
from datetime import timedelta

import pytest

from mirage.core.events import TelemetryEvent
from mirage.core.types import EventType
from mirage.storage.activity import ActivityRepo
from mirage.telemetry.defense import waf_summary


def _hit(clock, delta_ms, sid="first", rule="W201", mode="balanced"):
    return TelemetryEvent(
        ts=(clock.now() + timedelta(milliseconds=delta_ms)).isoformat(timespec="milliseconds"),
        session_id=sid,
        type=EventType.WAF_BLOCKED,
        payload={"mode": mode, "rule": rule, "request_id": "private-sample"},
    )


@pytest.mark.parametrize("window,buckets", [("15m", 15), ("1h", 12), ("24h", 24), ("7d", 28)])
async def test_empty_window_is_zero_filled(rt, clock, window, buckets):
    result = await waf_summary(ActivityRepo(rt.db), clock.now(), window)
    assert result["blocked"] == result["affected_sessions"] == 0
    assert len(result["trend"]) == buckets
    assert all(point["blocked"] == 0 for point in result["trend"])
    assert result["trend"][-1]["until"] == clock.iso_now()
    assert result["rules"] == [] and result["modes"] == {}


async def test_window_boundaries_and_distinct_sessions(rt, clock):
    clock.advance(0.123)
    await rt.events.add_many(
        [
            _hit(clock, -900000, sid="outside"),
            _hit(clock, -899999),
            _hit(clock, -60000),
            _hit(clock, -59999, sid="second", rule="W301", mode="strict"),
            _hit(clock, 0, rule="W301", mode="strict"),
            _hit(clock, 1, sid="future"),
            TelemetryEvent(
                ts=clock.iso_now(), type=EventType.RESPONSE_SENT, payload={"status": 403}
            ),
        ]
    )
    result = await waf_summary(ActivityRepo(rt.db), clock.now(), "15m")
    assert result["blocked"] == 4 and result["affected_sessions"] == 2
    assert [p["blocked"] for p in result["trend"]] == [1] + [0] * 12 + [1, 2]
    assert result["rules"] == [{"rule": "W201", "blocked": 2}, {"rule": "W301", "blocked": 2}]
    assert result["modes"] == {"balanced": 2, "strict": 2}
    assert "private-sample" not in json.dumps(result)


async def test_waf_counts_not_truncated_and_malformed_categories_are_sanitized(rt, clock):
    await rt.events.add_many([_hit(clock, 0, sid=str(i)) for i in range(2100)])
    await rt.events.add_many([_hit(clock, 0, rule="not-public", mode="not-public")])
    await rt.db.execute(
        "INSERT INTO events(event_id,ts,type,payload_json) VALUES (?,?,?,?)",
        ("bad", clock.iso_now(), "waf.blocked", "malformed"),
    )
    result = await waf_summary(ActivityRepo(rt.db), clock.now(), "1h")
    assert result["blocked"] == 2102 and result["affected_sessions"] == 2101
    assert result["rules"][0] == {"rule": "W201", "blocked": 2100}
    assert result["rules"][1] == {"rule": "unknown", "blocked": 2}
    assert result["modes"]["unknown"] == 2 and "not-public" not in json.dumps(result)
