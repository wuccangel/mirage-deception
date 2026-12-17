"""Read-only dashboard aggregates over persisted telemetry, not sampled session lists."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from mirage.storage.db import Database


class ActivityRepo:
    def __init__(self, db: Database) -> None:
        self._db = db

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
