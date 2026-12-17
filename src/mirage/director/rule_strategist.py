"""Bounded, deterministic detection of consecutive WAF blocks."""

from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime

from mirage.config.settings import Settings
from mirage.core.events import TelemetryEvent
from mirage.core.review import ReviewSummary
from mirage.core.types import EventType


@dataclass(slots=True)
class _Window:
    sequence: int = 0
    version: int = -1
    blocked_at: deque[float] = field(default_factory=deque)
    next_review: float = 0


@dataclass(frozen=True, slots=True)
class Review:
    session_id: str
    version: int
    summary: ReviewSummary


class RuleStrategist:
    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._windows: OrderedDict[str, _Window] = OrderedDict()

    @property
    def tracked(self) -> int:
        return len(self._windows)

    def observe(self, event: TelemetryEvent, now: float) -> Review | None:
        sid = event.session_id
        if event.type != EventType.RESPONSE_SENT or not sid:
            return None
        seq = event.payload.get("request_number")
        version = event.payload.get("policy_version")
        mode = event.payload.get("waf_mode")
        if type(seq) is not int or seq < 1 or type(version) is not int or version < 0:
            return None
        cfg = self._settings
        ts = datetime.fromisoformat(event.ts).timestamp()
        if not 0 <= now - ts <= cfg.director_window_seconds:
            return None
        blocked = event.payload.get("waf_blocked") is True and mode in (
            "permissive",
            "balanced",
            "strict",
        )
        window = self._windows.get(sid)
        if window is None:
            if not blocked:
                return None
            if len(self._windows) >= cfg.director_max_sessions:
                self._windows.popitem(last=False)
            window = self._windows[sid] = _Window()
        if seq <= window.sequence:
            return None
        self._windows.move_to_end(sid)
        times = window.blocked_at
        # A gap (including a dropped event) or a policy revision breaks continuity.
        if not blocked or seq != window.sequence + 1 or version != window.version:
            times.clear()
        window.sequence = seq
        window.version = version
        if not blocked or ts < window.next_review:
            return None
        if times and ts < times[-1]:
            times.clear()
        while times and ts - times[0] > cfg.director_window_seconds:
            times.popleft()
        times.append(ts)
        if len(times) < cfg.director_threshold:
            return None
        summary = ReviewSummary(
            consecutive_blocks=len(times), window_seconds=cfg.director_window_seconds, mode=mode
        )
        times.clear()
        window.next_review = ts + cfg.director_cooldown_seconds
        return Review(sid, version, summary)
