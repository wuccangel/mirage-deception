"""Virtual internal service registry. Lookup only; there is NO outbound networking."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from mirage.config.scenario import ServiceCfg


@dataclass(frozen=True, slots=True)
class ServiceEntry:
    host: str
    port: int
    scheme: str
    responder: str


class ServiceRegistry:
    def __init__(self, services: list[ServiceCfg]) -> None:
        self._by_key: dict[tuple[str, int], ServiceEntry] = {
            (s.host.lower(), s.port): ServiceEntry(s.host.lower(), s.port, s.scheme, s.responder)
            for s in services
        }

    def lookup(self, host: str, port: int | None = None, scheme: str = "http") -> ServiceEntry | None:
        port = port if port is not None else (443 if scheme == "https" else 80)
        return self._by_key.get((host.lower().rstrip("."), port))

    def hosts(self) -> list[str]:
        return sorted({e.host for e in self._by_key.values()})

    @staticmethod
    def miss_outcome(seed: int, host: str, port: int) -> tuple[str, float]:
        """Deterministic failure mode + simulated elapsed seconds for unknown targets."""
        h = hashlib.sha256(f"{seed}|{host.lower()}|{port}".encode()).digest()
        mode = ("timeout", "refused", "timeout", "unreachable")[h[0] % 4]
        elapsed = {"timeout": 5.0 + h[1] / 255.0, "refused": 0.02 + h[1] / 5000.0,
                   "unreachable": 1.0 + h[1] / 255.0}[mode]
        return mode, round(elapsed, 3)
