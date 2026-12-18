"""Optional bounded, off-path defense reviews. No request handler awaits this worker."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from contextlib import suppress

from mirage.config.settings import Settings
from mirage.core.clock import Clock
from mirage.core.events import EventBus, TelemetryEvent
from mirage.core.types import EventType
from mirage.director.ai_strategist import AIStrategist, Reviewer, Verdict
from mirage.director.rule_strategist import Review, RuleStrategist
from mirage.tarpit.policy_override import PolicyConflict

log = logging.getLogger(__name__)


class Director:
    def __init__(
        self,
        settings: Settings,
        clock: Clock,
        bus: EventBus,
        harden: Callable[[str, int], Awaitable[bool]],
        reviewer: Reviewer,
    ) -> None:
        self._cfg = settings
        self._bus = bus
        self._clock = clock
        self._harden = harden
        self._advisor = AIStrategist(settings, reviewer)
        self._pending: asyncio.Task[None] | None = None
        self._closing = False
        self._progress = asyncio.Condition()
        self._settled = 0
        self._in_flight = 0
        self._rules = RuleStrategist(settings)
        self._queue: asyncio.Queue[TelemetryEvent] | None = None
        self._worker: asyncio.Task[None] | None = None
        self.reviewed = 0
        self.hardened = 0
        self.errors = 0

    def start(self) -> None:
        if not self._cfg.director_enabled or self._worker is not None:
            return
        self._rules = RuleStrategist(self._cfg)
        self._closing = False
        self._queue = self._bus.subscribe(maxsize=512, types=frozenset({EventType.RESPONSE_SENT}))
        self._worker = asyncio.create_task(self._run(self._queue), name="mirage-director")

    async def drain(self) -> None:
        """Fence previously accepted reviews without waiting for all future traffic."""
        queue = self._queue
        if queue is None:
            return
        async with self._progress:
            target = self._settled + self._in_flight + queue.qsize()
            await self._progress.wait_for(lambda: self._settled >= target)
            pending = self._pending
        if pending is not None:
            await asyncio.shield(pending)

    async def stop(self) -> None:
        if self._queue is None or self._worker is None:
            return
        self._closing = True
        self._bus.unsubscribe(self._queue)
        try:
            await self.drain()
        finally:
            self._worker.cancel()
            with suppress(asyncio.CancelledError):
                await self._worker
            if self._pending is not None:
                self._pending.cancel()
                with suppress(asyncio.CancelledError):
                    await self._pending
                self._pending = None
            self._worker = self._queue = None

    def status(self) -> dict[str, object]:
        return {
            "running": self._worker is not None and not self._worker.done(),
            "auto_harden": self._cfg.director_auto_harden,
            "llm_enabled": self._advisor.enabled,
            "model_calls": self._advisor.calls,
            "charged_tokens": self._advisor.charged_tokens,
            "model_fallbacks": self._advisor.fallbacks,
            "tracked_sessions": self._rules.tracked,
            "queue_depth": self._queue.qsize() if self._queue is not None else 0,
            "reviewed": self.reviewed,
            "hardened": self.hardened,
            "errors": self.errors,
            "threshold": self._cfg.director_threshold,
            "window_seconds": self._cfg.director_window_seconds,
            "ttl_seconds": self._cfg.director_ttl_seconds,
        }

    async def _run(self, queue: asyncio.Queue[TelemetryEvent]) -> None:
        while True:
            event = await queue.get()
            self._in_flight = 1
            try:
                review = self._rules.observe(event, self._clock.timestamp())
                if review is not None:
                    await self._review(review)
            except Exception:
                self.errors += 1
                log.exception("Defensive review failed; continuing with the existing policy")
            finally:
                queue.task_done()
                async with self._progress:
                    self._settled += 1
                    self._in_flight = 0
                    self._progress.notify_all()

    async def _review(self, review: Review) -> None:
        action = "advisory"
        if self._cfg.director_auto_harden:
            try:
                applied = await self._harden(review.session_id, review.version)
            except PolicyConflict:
                applied = False
            if applied:
                action = "temporary_strict"
                self.hardened += 1
            else:
                action = "unchanged"
        # Never queue HTTP work behind a model. When the single review slot is
        # busy, classify this alert locally and continue with the next event.
        if not self._advisor.enabled:
            self._publish(review, action, Verdict())
        elif self._closing:
            self._publish(review, action, self._advisor.fallback("shutdown"))
        elif self._pending is not None and not self._pending.done():
            self._publish(review, action, self._advisor.fallback("busy"))
        else:
            self._pending = asyncio.create_task(
                self._classify(review, action), name="mirage-director-advice"
            )

    async def _classify(self, review: Review, action: str) -> None:
        verdict = await self._advisor.advise(review.session_id, review.summary)
        self._publish(review, action, verdict)

    def _publish(self, review: Review, action: str, verdict: Verdict) -> None:
        self.reviewed += 1
        self._bus.publish(
            TelemetryEvent(
                ts=self._clock.iso_now(),
                session_id=review.session_id,
                type=EventType.DIRECTOR_REVIEWED,
                payload={
                    **review.summary.model_dump(),
                    "action": action,
                    "priority": verdict.priority,
                    "source": verdict.source,
                    "fallback": verdict.fallback,
                    "reason": "repeated_blocks",
                },
            )
        )
