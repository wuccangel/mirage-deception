"""Optional review priority labels. This module has no authority to update policy."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from mirage.config.settings import Settings
from mirage.core.review import ReviewAdvice, ReviewSummary

log = logging.getLogger(__name__)
Reviewer = Callable[[ReviewSummary], Awaitable[tuple[ReviewAdvice, int] | None]]
# Reserve a conservative allowance for the fixed prompt, closed input and short reply.
_RESERVE = 256


@dataclass(frozen=True, slots=True)
class Verdict:
    priority: str = "review"
    source: str = "rule"
    fallback: str | None = None


class AIStrategist:
    def __init__(self, settings: Settings, reviewer: Reviewer) -> None:
        self._cfg = settings
        self._reviewer = reviewer
        self._calls: dict[str, int] = {}
        self.calls = 0
        self.charged_tokens = 0
        self.fallbacks = 0

    @property
    def enabled(self) -> bool:
        return self._cfg.director_enabled and self._cfg.director_llm_enabled

    def fallback(self, reason: str) -> Verdict:
        self.fallbacks += 1
        return Verdict(fallback=reason)

    async def advise(self, sid: str, summary: ReviewSummary) -> Verdict:
        if not self.enabled:
            return Verdict()
        cfg = self._cfg
        if (
            self.calls >= cfg.director_max_calls
            or self._calls.get(sid, 0) >= cfg.director_max_calls_per_session
            or self.charged_tokens + _RESERVE > cfg.director_token_budget
        ):
            return self.fallback("budget")
        # Account before awaiting. Invalid responses and timeouts still cost one call.
        self.calls += 1
        self._calls[sid] = self._calls.get(sid, 0) + 1
        self.charged_tokens += _RESERVE
        try:
            result = await asyncio.wait_for(self._reviewer(summary), cfg.director_timeout_seconds)
        except asyncio.TimeoutError:
            return self.fallback("timeout")
        except Exception as exc:  # noqa: BLE001 - isolate the provider from the local worker
            log.warning("Review provider failed: %s", type(exc).__name__)
            return self.fallback("provider")
        if not isinstance(result, tuple) or len(result) != 2:
            return self.fallback("invalid")
        advice, tokens = result
        if type(tokens) is not int or tokens <= 0 or not isinstance(advice, ReviewAdvice):
            return self.fallback("invalid")
        if advice.priority not in ("review", "high"):
            return self.fallback("invalid")
        self.charged_tokens += tokens - _RESERVE
        if self.charged_tokens > cfg.director_token_budget:
            return self.fallback("budget")
        return Verdict(priority=advice.priority, source="llm")
