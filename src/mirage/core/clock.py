"""Injectable clock abstraction for deterministic timestamps in tests."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Protocol

from mirage.core.compat import UTC


class Clock(Protocol):
    def now(self) -> datetime: ...

    def timestamp(self) -> float: ...

    def iso_now(self) -> str: ...


class SystemClock:
    """Real UTC system clock."""

    def now(self) -> datetime:
        return datetime.now(UTC)

    def timestamp(self) -> float:
        return self.now().timestamp()

    def iso_now(self) -> str:
        return self.now().isoformat(timespec="milliseconds")


class ManualClock:
    """Controllable clock for deterministic tests."""

    def __init__(self, initial: datetime | None = None) -> None:
        self._now = initial or datetime(2026, 12, 3, 12, 0, 0, tzinfo=UTC)

    def now(self) -> datetime:
        return self._now

    def timestamp(self) -> float:
        return self._now.timestamp()

    def iso_now(self) -> str:
        return self._now.isoformat(timespec="milliseconds")

    def advance(self, seconds: float) -> datetime:
        self._now = self._now + timedelta(seconds=seconds)
        return self._now

    def set(self, dt: datetime) -> None:
        self._now = dt if dt.tzinfo else dt.replace(tzinfo=UTC)
