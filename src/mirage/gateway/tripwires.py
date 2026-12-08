"""Tripwire matching (scenario-declared) against decoded request paths."""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import unquote

from mirage.config.scenario import TripwireCfg


@dataclass(frozen=True, slots=True)
class TripwireHit:
    label: str
    match: str
    weight: float


class TripwireMatcher:
    def __init__(self, tripwires: list[TripwireCfg]) -> None:
        self._tripwires = tripwires

    @staticmethod
    def _normalize(path: str) -> str:
        p = path
        for _ in range(2):  # tolerate double encoding
            p = unquote(p)
        return p.replace("\\", "/").lower()

    def match(self, path: str) -> list[TripwireHit]:
        p = self._normalize(path)
        hits: list[TripwireHit] = []
        for t in self._tripwires:
            m = t.match.lower()
            ok = (
                (t.kind == "path" and p.rstrip("/") == m.rstrip("/"))
                or (t.kind == "path_prefix" and p.startswith(m))
                or (t.kind == "path_contains" and m in p)
            )
            if ok:
                hits.append(TripwireHit(t.label or t.kind, t.match, t.weight))
        return hits

    def hidden_paths(self) -> list[str]:
        return [t.match for t in self._tripwires if t.label == "hidden_path"]
