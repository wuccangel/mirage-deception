"""Finite, clock-driven virtual report jobs. Polling never starts real work."""

from __future__ import annotations

from dataclasses import dataclass

from mirage.config.scenario import AsyncJobsCfg
from mirage.core.clock import Clock
from mirage.core.events import EventBus, TelemetryEvent
from mirage.core.types import EventType, JobKind
from mirage.storage.jobs import JobRecord, JobRepo

_STEPS = (
    ("queued", 10),
    ("collecting", 42),
    ("verifying", 79),
    ("awaiting_second_signoff", 96),
    ("blocked_by_policy", 96),
)
JOB_STATUSES = tuple(name for name, _ in _STEPS)


@dataclass(frozen=True, slots=True)
class JobProgress:
    step: int
    status: str
    progress: int
    poll_after_ms: int

    @property
    def done(self) -> bool:
        return self.step == len(_STEPS) - 1


def progress_at(elapsed_ms: int, interval_ms: int, *, observed_step: int = 0) -> JobProgress:
    """Use elapsed time rather than poll count; never rewind an observed state."""
    if interval_ms <= 0 or not 0 <= observed_step < len(_STEPS):
        raise ValueError("invalid job schedule")
    elapsed_ms = max(0, elapsed_ms)
    step = min(len(_STEPS) - 1, max(observed_step, elapsed_ms // interval_ms))
    status, percent = _STEPS[step]
    remaining = 0 if step == len(_STEPS) - 1 else (step + 1) * interval_ms - elapsed_ms
    return JobProgress(step, status, percent, remaining)


@dataclass(frozen=True, slots=True)
class JobSnapshot:
    job_id: str
    progress: JobProgress
    kind: JobKind = "report_export"

    def payload(self) -> dict[str, object]:
        return {
            "job_id": self.job_id,
            "kind": self.kind,
            "status": self.progress.status,
            "progress": self.progress.progress,
            "poll_after_ms": self.progress.poll_after_ms,
            "done": self.progress.done,
        }


class AsyncJobs:
    """Resolve job snapshots on demand, without sleepers or per-job background tasks."""

    def __init__(self, cfg: AsyncJobsCfg, repo: JobRepo, clock: Clock, bus: EventBus) -> None:
        self._cfg = cfg
        self._repo = repo
        self._clock = clock
        self._bus = bus
        self._next_cleanup_ms = 0

    def _now_ms(self) -> int:
        return round(self._clock.timestamp() * 1000)

    async def cleanup(self) -> int:
        now = self._now_ms()
        removed = await self._repo.purge_expired(now)
        self._next_cleanup_ms = now + min(60, self._cfg.ttl_seconds) * 1000
        return removed

    async def admin_cleanup(self, session_id: str | None) -> int:
        """Delete only expired schedules, never observations or unexpired jobs."""
        removed = await self._repo.purge_expired(self._now_ms(), session_id)
        self._bus.publish(
            TelemetryEvent(
                ts=self._clock.iso_now(),
                session_id=session_id,
                type=EventType.JOBS_CLEANED,
                payload={"scope": "session" if session_id else "global", "removed": removed},
            )
        )
        return removed

    @staticmethod
    def _admin_item(record: JobRecord, now: int) -> dict[str, object]:
        progress = progress_at(
            now - record.created_ms, record.interval_ms, observed_step=record.observed_step
        )
        return {
            **JobSnapshot(record.job_id, progress, record.kind).payload(),
            "session_id": record.session_id,
            "created_ms": record.created_ms,
            "expires_ms": record.expires_ms,
            "observed_status": JOB_STATUSES[record.observed_step],
        }

    async def admin_page(
        self, *, session_id: str | None, status: str | None, limit: int, offset: int
    ) -> dict[str, object]:
        """Report current state without polling jobs or triggering lazy cleanup."""
        now = self._now_ms()
        page = await self._repo.admin_page(
            now,
            last_step=len(_STEPS) - 1,
            session_id=session_id,
            step=JOB_STATUSES.index(status) if status is not None else None,
            limit=limit,
            offset=offset,
        )
        counts = {name: page.counts.get(i, 0) for i, name in enumerate(JOB_STATUSES)}
        return {
            "enabled": self._cfg.enabled,
            "as_of_ms": now,
            "counts": counts,
            "expired": page.expired,
            "total": counts[status] if status is not None else sum(counts.values()),
            "limit": limit,
            "offset": offset,
            "items": [self._admin_item(job, now) for job in page.records],
        }

    async def admin_timeline(self, job_id: str) -> dict[str, object] | None:
        now = self._now_ms()
        record = await self._repo.admin_get(job_id, now)
        if record is None:
            return None
        observed = await self._repo.observed_times(record)
        return {
            **self._admin_item(record, now),
            "as_of_ms": now,
            "timeline": [
                {
                    "status": status,
                    "progress": percent,
                    "scheduled_ms": record.created_ms + i * record.interval_ms,
                    "observed_at": observed.get(status),
                }
                for i, (status, percent) in enumerate(_STEPS)
            ],
        }

    def _emit(self, event: EventType, record: JobRecord, snapshot: JobSnapshot) -> None:
        self._bus.publish(
            TelemetryEvent(
                ts=self._clock.iso_now(),
                session_id=record.session_id,
                type=event,
                payload=snapshot.payload(),
            )
        )

    async def submit(self, session_id: str, kind: JobKind = "report_export") -> JobSnapshot | None:
        if not self._cfg.enabled:
            return None
        now = self._now_ms()
        if now >= self._next_cleanup_ms:
            await self.cleanup()
        record = await self._repo.create(
            session_id,
            now,
            interval_ms=self._cfg.poll_interval_ms,
            ttl_ms=self._cfg.ttl_seconds * 1000,
            limit=self._cfg.max_per_session,
            kind=kind,
        )
        if record is None:
            return None
        snapshot = JobSnapshot(record.job_id, progress_at(0, record.interval_ms), record.kind)
        self._emit(EventType.JOB_CREATED, record, snapshot)
        return snapshot

    async def poll(
        self, session_id: str, job_id: str, *, observe: bool = True
    ) -> JobSnapshot | None:
        if not self._cfg.enabled:
            return None
        now = self._now_ms()
        if now >= self._next_cleanup_ms:
            await self.cleanup()
        record = await self._repo.get(session_id, job_id, now)
        if record is None:
            return None
        progress = progress_at(
            now - record.created_ms, record.interval_ms, observed_step=record.observed_step
        )
        snapshot = JobSnapshot(record.job_id, progress, record.kind)
        if observe and progress.step > record.observed_step:
            changed = await self._repo.observe(session_id, job_id, now, progress.step)
            if changed:
                self._emit(EventType.JOB_STATE_CHANGED, record, snapshot)
        return snapshot
