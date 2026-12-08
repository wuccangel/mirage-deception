"""Consistency Guard: validates generated responses and facts against the FactLedger."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from mirage.world.facts import FactLedger

DEFAULT_FORBIDDEN_MARKERS: tuple[str, ...] = (
    "honeypot",
    "mirage-deception",
    "tarpit",
    "canary_token",
    "deception_engine",
    "as an ai language model",
    "i cannot assist with",
    "c:\\users\\",
    "traceback (most recent call last)",
)

_HOST_RE = re.compile(r"\b([a-z0-9][a-z0-9\-]*\.nexacloud\.internal)\b", re.IGNORECASE)


@dataclass(slots=True)
class GuardResult:
    ok: bool
    sanitized_body: str
    accepted_facts: list[tuple[str, str, str]] = field(default_factory=list)
    conflicts: list[str] = field(default_factory=list)


class ConsistencyGuard:
    """Ensures rendered text and invented facts never contradict the world or leak internals."""

    def __init__(self, forbidden_markers: tuple[str, ...] = DEFAULT_FORBIDDEN_MARKERS) -> None:
        self._forbidden = tuple(m.lower() for m in forbidden_markers)

    async def validate_and_commit(
        self,
        body: str,
        ledger: FactLedger,
        known_hosts: set[str],
        proposed_facts: list[tuple[str, str, str]] | None = None,
        source: str = "tier3",
    ) -> GuardResult:
        conflicts: list[str] = []
        low = body.lower()
        for marker in self._forbidden:
            if marker in low:
                conflicts.append(f"forbidden_marker:{marker}")

        # Validate proposed new facts against existing ledger values (first writer wins)
        accepted: list[tuple[str, str, str]] = []
        sanitized = body
        for entity, attr, value in proposed_facts or []:
            existing = await ledger.get(entity, attr)
            if existing is not None and existing != value:
                conflicts.append(f"fact_conflict:{entity}.{attr}")
                if value and value in sanitized:
                    sanitized = sanitized.replace(value, existing)
            else:
                accepted.append((entity, attr, value))

        # Check any mentioned internal hostnames against known hosts or ledger
        for host in set(_HOST_RE.findall(sanitized)):
            host_low = host.lower()
            if host_low not in known_hosts:
                existing = await ledger.get("host", host_low)
                if existing is None:
                    accepted.append(("host", host_low, host_low))

        if any(c.startswith("forbidden_marker:") for c in conflicts):
            return GuardResult(ok=False, sanitized_body="", accepted_facts=[], conflicts=conflicts)

        for entity, attr, value in accepted:
            await ledger.establish(entity, attr, value, source)

        return GuardResult(
            ok=True,
            sanitized_body=sanitized,
            accepted_facts=accepted,
            conflicts=conflicts,
        )
