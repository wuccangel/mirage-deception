"""Bounded UTC trend series for blue-team dashboards."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, Literal

from mirage.core.compat import UTC
from mirage.storage.activity import ActivityRepo

WafWindow = Literal["15m", "1h", "24h", "7d"]
# Bucket count and width in seconds. Each bucket is (start, end].
_WINDOWS = {"15m": (15, 60), "1h": (12, 300), "24h": (24, 3600), "7d": (28, 21600)}


async def waf_summary(repo: ActivityRepo, now: datetime, window: WafWindow) -> dict[str, Any]:
    count, width = _WINDOWS[window]
    end = now.astimezone(UTC)
    interval = timedelta(seconds=width)
    since = (end - count * interval).isoformat(timespec="milliseconds")
    until = end.isoformat(timespec="milliseconds")
    rows = await repo.waf_breakdown(since, until, width * 1000)
    dimensions: dict[str, dict[str, int]] = {"mode": {}, "rule": {}}
    sessions = 0
    values = [0] * count
    for row in rows:
        kind, label, n = row["kind"], row["label"], row["n"]
        if kind == "sessions":
            sessions = n
        elif kind == "bucket":
            if label is not None and 0 <= label < count:
                values[count - 1 - label] = n
        else:
            dimensions[kind][label] = n
    rules = sorted(dimensions["rule"].items(), key=lambda pair: (-pair[1], pair[0]))
    return {
        "window": window,
        "since": since,
        "until": until,
        "bucket_seconds": width,
        "blocked": sum(values),
        "affected_sessions": sessions,
        "trend": [
            {
                "until": (end - (count - 1 - i) * interval).isoformat(timespec="milliseconds"),
                "blocked": value,
            }
            for i, value in enumerate(values)
        ],
        "rules": [{"rule": key, "blocked": n} for key, n in rules],
        "modes": dimensions["mode"],
    }
