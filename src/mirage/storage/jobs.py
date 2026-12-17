"""Session-scoped virtual job schedules, stored as UTC epoch milliseconds."""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from mirage.storage.db import Database


@dataclass(frozen=True, slots=True)
class JobRecord:
    job_id: str
    session_id: str
    created_ms: int
    interval_ms: int
    expires_ms: int
    observed_step: int = 0


class JobRepo:
    def __init__(self, db: Database) -> None:
        self._db = db

    async def create(
        self, session_id: str, now_ms: int, *, interval_ms: int, ttl_ms: int, limit: int
    ) -> JobRecord | None:
        """Check quota in the INSERT itself, including completed but unexpired jobs."""
        job_id = uuid.uuid4().hex
        expires_ms = now_ms + ttl_ms
        inserted = await self._db.execute_count(
            "INSERT INTO async_jobs (job_id, session_id, created_ms, interval_ms, expires_ms) "
            "SELECT ?, ?, ?, ?, ? WHERE (SELECT COUNT(*) FROM async_jobs "
            "WHERE session_id=? AND expires_ms>?) < ?",
            (job_id, session_id, now_ms, interval_ms, expires_ms, session_id, now_ms, limit),
        )
        if not inserted:
            return None
        return JobRecord(job_id, session_id, now_ms, interval_ms, expires_ms)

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

    async def purge_expired(self, now_ms: int) -> int:
        return await self._db.execute_count("DELETE FROM async_jobs WHERE expires_ms<=?", (now_ms,))
