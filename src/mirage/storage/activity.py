"""Read-only dashboard aggregates over persisted telemetry, not sampled session lists."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from mirage.storage.db import Database


class ActivityRepo:
    def __init__(self, db: Database) -> None:
        self._db = db

    async def overview_totals(self) -> dict[str, Any]:
        """Full persisted totals, independent of the recent scoring and alert samples."""
        row = await self._db.fetchone(
            """
            SELECT COUNT(*) AS total_sessions, COALESCE(SUM(engaged), 0) AS engaged_sessions,
                   COALESCE(SUM(request_count), 0) AS total_requests,
                   COUNT(CASE WHEN risk_score < 25 THEN 1 END) AS low,
                   COUNT(CASE WHEN risk_score >= 25 AND risk_score < 60 THEN 1 END) AS medium,
                   COUNT(CASE WHEN risk_score >= 60 AND risk_score < 100 THEN 1 END) AS high,
                   COUNT(CASE WHEN risk_score >= 100 THEN 1 END) AS critical,
                   (SELECT COUNT(*) FROM canaries) AS canaries_issued,
                   (SELECT COUNT(*) FROM canaries WHERE reuse_count>0) AS canaries_reused,
                   (SELECT COUNT(*) FROM eval_runs WHERE ended_at IS NULL) AS active_runs
            FROM sessions
            """
        )
        totals = dict(row)
        totals["risk_distribution"] = {
            name: totals.pop(name) for name in ("low", "medium", "high", "critical")
        }
        return totals

    async def stage_counts(self) -> list[dict[str, Any]]:
        rows = await self._db.fetchall(
            "SELECT chain_id, stage, COUNT(*) AS n FROM chain_progress GROUP BY chain_id, stage"
        )
        return [dict(row) for row in rows]

    async def waf_breakdown(self, since: str, until: str, bucket_ms: int) -> list[dict[str, Any]]:
        """One snapshot for all dimensions. Mirage stores UTC ISO timestamps with milliseconds."""
        rows = await self._db.fetchall(
            """
            WITH hits AS (
                SELECT session_id,
                       CAST(strftime('%s', ts) AS INTEGER) * 1000
                           + CAST(substr(strftime('%f', ts), 4, 3) AS INTEGER) AS at_ms,
                       CASE WHEN json_valid(payload_json) THEN payload_json ELSE '{}' END AS data
                FROM events WHERE type='waf.blocked' AND ts > ? AND ts <= ?
                                  AND strftime('%s', ts) IS NOT NULL
            ), categories AS (
                SELECT session_id, (? - at_ms) / ? AS age,
                       json_extract(data, '$.rule') AS rule_id,
                       json_extract(data, '$.mode') AS mode_id
                FROM hits
            )
            SELECT 'sessions' AS kind, NULL AS label, COUNT(DISTINCT session_id) AS n FROM hits
            UNION ALL
            SELECT 'bucket', age, COUNT(*) FROM categories GROUP BY age
            UNION ALL
            SELECT 'rule', CASE WHEN rule_id GLOB 'W[0-9][0-9][0-9]' THEN rule_id
                                ELSE 'unknown' END, COUNT(*) FROM categories GROUP BY 2
            UNION ALL
            SELECT 'mode', CASE WHEN mode_id IN ('permissive','balanced','strict') THEN mode_id
                                ELSE 'unknown' END, COUNT(*) FROM categories GROUP BY 2
            """,
            (since, until, round(datetime.fromisoformat(until).timestamp() * 1000), bucket_ms),
        )
        return [dict(row) for row in rows]

    async def session_activity(self, session_id: str) -> dict[str, Any]:
        """Count a single session's HTTP and adapter activity without loading raw requests."""
        rows = await self._db.fetchall(
            """
            WITH protocol_events AS (
                SELECT type, ts, CASE WHEN json_valid(payload_json) THEN payload_json
                                      ELSE '{}' END AS data
                FROM events WHERE session_id = ?
                    AND type IN ('protocol.connected', 'protocol.command', 'protocol.ceiling_hit')
            ), classified AS (
                SELECT type, ts, json_extract(data, '$.protocol') AS name,
                       json_extract(data, '$.via') AS via FROM protocol_events
            )
            SELECT name, MIN(ts) AS first_ts, MAX(ts) AS last_ts,
                   SUM(type='protocol.connected') AS connections,
                   SUM(type='protocol.command') AS commands,
                   SUM(type='protocol.ceiling_hit') AS ceiling_hits,
                   SUM(CASE WHEN type='protocol.connected' AND via='ip' THEN 1 ELSE 0 END) AS ip,
                   SUM(CASE WHEN type='protocol.connected' AND via='canary' THEN 1 ELSE 0 END) AS marker,
                   SUM(CASE WHEN type='protocol.connected' AND via='new' THEN 1 ELSE 0 END) AS fresh,
                   SUM(CASE WHEN type='protocol.connected' AND via='protocol' THEN 1 ELSE 0 END) AS reused
            FROM classified WHERE name IN ('redis', 'memcached', 'mq') GROUP BY name
            ORDER BY name
            """,
            (session_id,),
        )
        http = await self._db.fetchone(
            "SELECT COUNT(*) AS requests, MIN(ts) AS first_ts, MAX(ts) AS last_ts, "
            "(SELECT COUNT(*) FROM events WHERE session_id=? AND type='waf.blocked') AS waf_blocked "
            "FROM requests WHERE session_id=?",
            (session_id, session_id),
        )
        protocols = []
        for row in rows:
            counts = dict(row)
            via = {
                "ip": counts.pop("ip"),
                "canary": counts.pop("marker"),
                "new": counts.pop("fresh"),
                "protocol": counts.pop("reused"),
            }
            via["unknown"] = counts["connections"] - sum(via.values())
            protocols.append({**counts, "via": via})
        return {"http": dict(http), "protocols": protocols}

    async def recent_reviews(self, limit: int = 10) -> list[dict[str, Any]]:
        """Include only the closed labels used by the admin table, not provider data."""
        rows = await self._db.fetchall(
            "SELECT ts, session_id, payload_json FROM events WHERE type='director.reviewed' "
            "AND json_valid(payload_json) ORDER BY id DESC LIMIT ?",
            (limit,),
        )
        allowed = {
            "priority": ("review", "high"),
            "source": ("rule", "llm"),
            "action": ("temporary_strict", "advisory", "unchanged"),
            "fallback": ("invalid", "provider", "busy", "timeout", "shutdown", "budget"),
        }
        reviews = []
        for row in rows:
            payload = json.loads(row["payload_json"])
            if not isinstance(payload, dict):
                continue
            values = {
                key: payload[key] if payload.get(key) in choices else None
                for key, choices in allowed.items()
            }
            reviews.append({"session_id": row["session_id"], "ts": row["ts"], **values})
        return reviews

    async def recent_policies(self, limit: int) -> list[dict[str, Any]]:
        """Use committed decisions rather than the best-effort live queue."""
        rows = await self._db.fetchall(
            "SELECT id, session_id, ts, source, previous_mode, waf_mode, effective_mode, "
            "expires_at, rollback_from_id, latency_multiplier, page_size_override "
            "FROM policy_decisions ORDER BY id DESC LIMIT ?",
            (limit,),
        )
        return [dict(row) for row in rows]
