
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field

from mirage.config.scenario import GatewayCfg
from mirage.gateway.tripwires import TripwireHit, TripwireMatcher

CANARY_REPLAY_WEIGHT = 100.0
REPEAT_TRIPWIRE_FACTOR = 0.25


@dataclass(slots=True)
class ScoreOutcome:
    score: float
    engaged: bool
    newly_engaged: bool
    tripwire_hits: list[TripwireHit] = field(default_factory=list)
    signals: list[str] = field(default_factory=list)
    delta: float = 0.0


class BehaviorScorer:
    def __init__(self, cfg: GatewayCfg, matcher: TripwireMatcher) -> None:
        self._cfg = cfg
        self._matcher = matcher
        self._misses: dict[str, deque[float]] = {}
        self._seen_tripwires: dict[str, set[str]] = {}

    def decay(self, score: float, last_ts: float, now: float) -> float:
        dt = max(0.0, now - last_ts)
        return score * 0.5 ** (dt / self._cfg.score_half_life_seconds)

    def evaluate(
        self,
        session_id: str,
        path: str,
        status: int,
        canary_hits: list[str],
        prior_score: float,
        prior_ts: float,
        prior_engaged: bool,
        now: float,
    ) -> ScoreOutcome:
        score = self.decay(prior_score, prior_ts, now)
        before = score
        signals: list[str] = []

        hits = self._matcher.match(path)
        seen = self._seen_tripwires.setdefault(session_id, set())
        for h in hits:
            key = f"{h.label}:{h.match}"
            score += h.weight * (REPEAT_TRIPWIRE_FACTOR if key in seen else 1.0)
            seen.add(key)
            signals.append(f"tripwire:{h.label}")

        if canary_hits:
            score += CANARY_REPLAY_WEIGHT
            signals.append("canary_replay")

        if status == 404:
            window = self._misses.setdefault(session_id, deque())
            window.append(now)
            cutoff = now - self._cfg.enum_window_seconds
            while window and window[0] < cutoff:
                window.popleft()
            if len(window) > self._cfg.enum_miss_threshold:
                score += self._cfg.enum_weight
                window.clear()  # re-arm; avoid re-scoring the same burst
                signals.append("enumeration_burst")

        engaged = prior_engaged or score >= self._cfg.engage_threshold
        return ScoreOutcome(
            score=round(score, 3),
            engaged=engaged,
            newly_engaged=engaged and not prior_engaged,
            tripwire_hits=hits,
            signals=signals,
            delta=round(score - before, 3),
        )
