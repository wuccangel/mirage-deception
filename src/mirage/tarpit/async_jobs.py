"""Finite, clock-driven virtual report jobs. Polling never starts real work."""

from __future__ import annotations

from dataclasses import dataclass

_STEPS = (
    ("queued", 10),
    ("collecting", 42),
    ("verifying", 79),
    ("awaiting_second_signoff", 96),
    ("blocked_by_policy", 96),
)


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
