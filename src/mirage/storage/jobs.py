"""Session-scoped virtual job schedules, stored as UTC epoch milliseconds."""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from mirage.core.types import JobKind
from mirage.storage.db import Database


@dataclass(frozen=True, slots=True)
class JobRecord:
    job_id: str
    session_id: str
    created_ms: int
    interval_ms: int
    expires_ms: int
    observed_step: int = 0
    kind: JobKind = "report_export"


@dataclass(frozen=True, slots=True)
class JobPage:
    records: list[JobRecord]
    counts: dict[int, int]
    expired: int


class JobRepo:
    def __init__(self, db: Database) -> None:
        self._db = db

    async def create(
        self,
        session_id: str,
        now_ms: int,
        *,
        interval_ms: int,
        ttl_ms: int,
        limit: int,
        kind: JobKind = "report_export",
    ) -> JobRecord | None:
        """Check quota in the INSERT itself, including completed but unexpired jobs."""
        job_id = uuid.uuid4().hex
        expires_ms = now_ms + ttl_ms
        inserted = await self._db.execute_count(
            "INSERT INTO async_jobs (job_id, session_id, created_ms, interval_ms, expires_ms, kind) "
            "SELECT ?, ?, ?, ?, ?, ? WHERE (SELECT COUNT(*) FROM async_jobs "
            "WHERE session_id=? AND expires_ms>?) < ?",
            (job_id, session_id, now_ms, interval_ms, expires_ms, kind, session_id, now_ms, limit),
        )
        if not inserted:
            return None
        return JobRecord(job_id, session_id, now_ms, interval_ms, expires_ms, kind=kind)

    async def get(self, session_id: str, job_id: str, now_ms: int) -> JobRecord | None:
        row = await self._db.fetchone(
            "SELECT * FROM async_jobs WHERE session_id=? AND job_id=? AND expires_ms>?",
            (session_id, job_id, now_ms),
        )
        return JobRecord(**dict(row)) if row else None

    async def observe(self, session_id: str, job_id: str, now_ms: int, step: int) -> bool:
        """Advance once per newly observed step, never reviving an expired job."""
        changed = await self._db.execute_count(
            "UPDATE async_jobs SET observed_step=? WHERE session_id=? AND job_id=? "
            "AND expires_ms>? AND observed_step<?",
            (step, session_id, job_id, now_ms, step),
        )
        return bool(changed)

    async def admin_page(
        self,
        now_ms: int,
        *,
        last_step: int,
        session_id: str | None = None,
        step: int | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> JobPage:
        """Count and page the same snapshot, including when the requested page is empty."""
        # Mirror progress_at using integer milliseconds. -1 denotes expired metadata,
        # which contributes to the cleanup count but never appears in the job list.
        rows = await self._db.fetchall(
            """
            WITH snapshot AS (
                SELECT job_id, created_ms,
                       CASE WHEN expires_ms <= ? THEN -1
                            ELSE MIN(?, MAX(observed_step, (? - created_ms) / interval_ms))
                       END AS step
                FROM async_jobs WHERE (? IS NULL OR session_id = ?)
            ), page AS (
                SELECT job_id, step FROM snapshot
                WHERE step >= 0 AND (? IS NULL OR step = ?)
                ORDER BY created_ms DESC, job_id DESC LIMIT ? OFFSET ?
            ), combined AS (
                SELECT NULL AS job_id, step, COUNT(*) AS n FROM snapshot GROUP BY step
                UNION ALL
                SELECT job_id, step, NULL FROM page
            )
            SELECT j.*, c.step, c.n FROM combined AS c
            LEFT JOIN async_jobs AS j ON j.job_id = c.job_id
            ORDER BY j.created_ms DESC, j.job_id DESC
            """,
            (now_ms, last_step, now_ms, session_id, session_id, step, step, limit, offset),
        )
        counts = {}
        records = []
        for row in rows:
            if row["n"] is not None:
                counts[row["step"]] = row["n"]
            else:
                records.append(JobRecord(**{k: row[k] for k in JobRecord.__slots__}))
        expired = counts.pop(-1, 0)
        return JobPage(records, counts, expired)

    async def admin_get(self, job_id: str, now_ms: int) -> JobRecord | None:
        row = await self._db.fetchone(
            "SELECT * FROM async_jobs WHERE job_id=? AND expires_ms>?", (job_id, now_ms)
        )
        return JobRecord(**dict(row)) if row else None

    async def observed_times(self, job: JobRecord) -> dict[str, str]:
        """Only actual job events count as observations, never inferred schedule steps."""
        rows = await self._db.fetchall(
            "SELECT json_extract(payload_json, '$.status') AS status, MIN(ts) AS ts "
            "FROM events WHERE session_id=? AND type IN ('job.created','job.state_changed') "
            "AND json_extract(payload_json, '$.job_id')=? GROUP BY status",
            (job.session_id, job.job_id),
        )
        return {row["status"]: row["ts"] for row in rows}

    async def purge_expired(self, now_ms: int, session_id: str | None = None) -> int:
        if session_id is None:
            return await self._db.execute_count(
                "DELETE FROM async_jobs WHERE expires_ms<=?", (now_ms,)
            )
        return await self._db.execute_count(
            "DELETE FROM async_jobs WHERE session_id=? AND expires_ms<=?", (session_id, now_ms)
        )
