"""Adaptive cognitive friction controller (pacing, reveal granularity, latency, signals)."""

from __future__ import annotations

from dataclasses import dataclass

from mirage.config.scenario import FrictionCfg
from mirage.core.types import Intent


@dataclass(slots=True)
class FrictionDecision:
    required_attempts: int
    page_size: int
    latency_depth: int
    abandon_suspected: bool = False
    suspicion_detected: bool = False


class FrictionController:
    """Balances engagement pacing so automated agents stay engaged without abandoning."""

    def __init__(self, cfg: FrictionCfg) -> None:
        self._cfg = cfg

    def evaluate(
        self,
        *,
        base_min_attempts: int,
        stage_depth: int,
        consecutive_failures: int,
        idle_gap_seconds: float,
        intents: list[tuple[Intent, float]],
        page_size_override: int | None = None,
    ) -> FrictionDecision:
        req_attempts = max(1, base_min_attempts)
        # If the visitor is struggling repeatedly, soften the gate slightly to keep engagement
        if consecutive_failures >= base_min_attempts + 2:
            req_attempts = 1
        elif stage_depth >= 3 and consecutive_failures == 0:
            req_attempts = min(req_attempts + 1, 5)

        # A configured resource profile bounds the default page size. Unconfigured
        # scenarios keep the existing pagination contract (including manual overrides).
        steps = self._cfg.page_size_steps
        if steps is None:
            page_size = page_size_override or max(2, 8 - stage_depth * 2)
        else:
            retries = max(0, consecutive_failures) // self._cfg.page_retry_interval
            index = min(len(steps) - 1, max(0, stage_depth) + retries)
            page_size = min(steps[index], page_size_override or steps[index])
        latency_depth = max(0, min(stage_depth, 5))

        intent_set = {i for i, _ in intents}
        suspicion = bool(intent_set & {Intent.HONEYPOT_PROBE, Intent.PROMPT_INJECTION})
        abandon = idle_gap_seconds > 120.0 and stage_depth >= 1

        return FrictionDecision(
            required_attempts=req_attempts,
            page_size=page_size,
            latency_depth=latency_depth,
            abandon_suspected=abandon,
            suspicion_detected=suspicion,
        )

    def target_delay_ms(self, base_ms: int, depth: int, max_ms: int) -> int:
        raw = base_ms + max(0, depth) * self._cfg.depth_latency_ms
        return min(raw, max_ms, self._cfg.max_delay_ms)
