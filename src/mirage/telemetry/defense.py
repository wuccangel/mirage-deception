"""Bounded UTC trend series and historical aggregates for blue-team reporting."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, Literal

from mirage.core.compat import UTC
from mirage.core.types import ProtocolName
from mirage.storage.activity import ActivityRepo

WafWindow = Literal["15m", "1h", "24h", "7d"]
# Bucket count and width in seconds. Each bucket is (start, end].
_WINDOWS = {"15m": (15, 60), "1h": (12, 300), "24h": (24, 3600), "7d": (28, 21600)}


def _waf_totals(sessions: int, rules: dict[str, int], modes: dict[str, int]) -> dict[str, Any]:
    ordered = sorted(rules.items(), key=lambda pair: (-pair[1], pair[0]))
    return {
        "blocked": sum(rules.values()),
        "affected_sessions": sessions,
        "rules": [{"rule": key, "blocked": n} for key, n in ordered],
        "modes": modes,
    }


def run_defense(counts: dict[str, dict[str, int]]) -> dict[str, Any]:
    """Normalize sparse SQL counts without inferring observations or changing scores."""
    totals = counts["totals"]
    base_protocols = (ProtocolName.REDIS, ProtocolName.MEMCACHED, ProtocolName.MQ)
    active_extra = [
        name
        for name in ProtocolName
        if name not in base_protocols
        and any(
            counts.get(bucket, {}).get(name.value, 0) > 0
            for bucket in (
                "protocol.sessions",
                "protocol.connected",
                "protocol.command",
                "protocol.ceiling_hit",
            )
        )
    ]
    by_protocol = {
        name.value: {
            "sessions": counts.get("protocol.sessions", {}).get(name.value, 0),
            "connections": counts.get("protocol.connected", {}).get(name.value, 0),
            "commands": counts.get("protocol.command", {}).get(name.value, 0),
            "ceiling_hits": counts.get("protocol.ceiling_hit", {}).get(name.value, 0),
        }
        for name in (*base_protocols, *active_extra)
    }
    policy_modes = counts.get("policy_modes", {})
    clues = counts.get("clues")
    evidence = None
    if clues is not None and clues["catalog_sessions"]:
        evidence = {
            **clues,
            "untracked_sessions": totals["sessions"] - clues["catalog_sessions"],
            "coverage": round(clues["direct"] / clues["registered"], 4)
            if clues["registered"]
            else None,
        }
    return {
        "session_count": totals["sessions"],
        "clues": evidence,
        "waf": _waf_totals(
            totals["waf_sessions"], counts.get("waf_rules", {}), counts.get("waf_modes", {})
        ),
        "protocols": {
            "sessions": totals["protocol_sessions"],
            "by_protocol": by_protocol,
            **{
                key: sum(row[key] for row in by_protocol.values())
                for key in ("connections", "commands", "ceiling_hits")
            },
        },
        "jobs": {
            "created": totals["jobs_created"],
            "observed_transitions": totals["job_changes"],
            "observed_terminal": totals["jobs_terminal"],
        },
        "director": {
            "reviewed": totals.get("reviews", 0),
            "high_priority": totals.get("high_priority", 0),
            "model_reviews": totals.get("model_reviews", 0),
            "fallbacks": totals.get("fallbacks", 0),
        },
        "policies": {
            "changes": sum(policy_modes.values()),
            "automatic": totals.get("automatic_changes", 0),
            "rollbacks": totals.get("rollbacks", 0),
            "affected_sessions": totals["policy_sessions"],
            "resets": totals["policy_resets"],
            "effective_modes": policy_modes,
        },
    }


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
    return {
        "window": window,
        "since": since,
        "until": until,
        "bucket_seconds": width,
        **_waf_totals(sessions, dimensions["rule"], dimensions["mode"]),
        "trend": [
            {
                "until": (end - (count - 1 - i) * interval).isoformat(timespec="milliseconds"),
                "blocked": value,
            }
            for i, value in enumerate(values)
        ],
    }
