"""Adaptive anti-fingerprinting probe detector and latency jitter controller (Phase 10-C)."""

from __future__ import annotations

import hashlib
from collections import deque
from dataclasses import dataclass
from urllib.parse import parse_qs

from mirage.core.http import RequestInfo

_STANDARD_QUERY_KEYS: frozenset[str] = frozenset(
    {
        "q", "query", "id", "page", "limit", "offset", "sort", "order", "filter", "status",
        "format", "include", "channel", "action", "token", "code", "state", "scope",
        "client_id", "redirect_uri", "response_type", "file", "path", "name", "type",
        "from", "to", "url", "next", "return_to", "callback", "debug", "view", "tab",
    }
)


@dataclass(frozen=True, slots=True)
class ProbeSignal:
    kind: str  # canonical_path | differential | noise_param | cookie_tamper
    detail: str


class AntiFingerprintController:
    """Bounded in-memory detector for honeypot fingerprinting & differential probes."""

    def __init__(self, *, enabled: bool = True, max_sessions: int = 1024) -> None:
        self.enabled = enabled
        self._max_sessions = max_sessions
        # session_id -> deque of (ts, path, header_digest)
        self._history: dict[str, deque[tuple[float, str, str]]] = {}
        # fingerprint_key -> deque of (ts, unknown_cookie)
        self._cookie_probes: dict[str, deque[tuple[float, str]]] = {}

    def _evict_if_needed(self, store: dict[str, deque]) -> None:
        if len(store) > self._max_sessions:
            oldest = next(iter(store))
            store.pop(oldest, None)

    def observe_request(
        self,
        session_id: str,
        req: RequestInfo,
        now_ts: float,
        *,
        is_canonical_probe: bool = False,
        unknown_cookie: str | None = None,
    ) -> list[ProbeSignal]:
        if not self.enabled:
            return []
        signals: list[ProbeSignal] = []

        if is_canonical_probe:
            signals.append(ProbeSignal("canonical_path", req.path[:128]))

        # 1. Differential header replay detection (4+ tweaked repeats within 30s on same path)
        hdr_sig = hashlib.sha1(
            "|".join(
                (
                    req.headers.get("origin", ""),
                    req.headers.get("x-forwarded-host", ""),
                    req.headers.get("x-original-url", ""),
                    req.headers.get("cookie", "")[:64],
                )
            ).encode()
        ).hexdigest()[:10]
        hist = self._history.setdefault(session_id, deque(maxlen=32))
        self._evict_if_needed(self._history)
        hist.append((now_ts, req.path, hdr_sig))
        recent_same_path = [h for h in hist if now_ts - h[0] <= 30.0 and h[1] == req.path]
        distinct_hdrs = {h[2] for h in recent_same_path}
        if len(recent_same_path) >= 4 and len(distinct_hdrs) >= 3:
            signals.append(
                ProbeSignal(
                    "differential",
                    f"path={req.path[:96]} variants={len(distinct_hdrs)}",
                )
            )

        # 2. Random noise query parameter detection (>=3 non-standard query params)
        if req.query:
            params = parse_qs(req.query, keep_blank_values=True)
            unknown_keys = [k for k in params if k.lower() not in _STANDARD_QUERY_KEYS]
            if len(unknown_keys) >= 3:
                signals.append(
                    ProbeSignal(
                        "noise_param",
                        f"unknown_keys={','.join(unknown_keys[:5])}",
                    )
                )

        # 3. Unknown cookie tamper burst (>=3 distinct unknown cookies from same client IP in 60s)
        if unknown_cookie:
            ck_q = self._cookie_probes.setdefault(req.client_ip, deque(maxlen=16))
            self._evict_if_needed(self._cookie_probes)
            ck_q.append((now_ts, unknown_cookie[:48]))
            recent_ck = {c for ts, c in ck_q if now_ts - ts <= 60.0}
            if len(recent_ck) >= 3:
                signals.append(
                    ProbeSignal("cookie_tamper", f"distinct_unknown={len(recent_ck)}")
                )

        return signals

    @staticmethod
    def latency_jitter_factor(session_seed: int, request_count: int) -> float:
        """Deterministic bounded multiplier in [0.75, 1.35] to disrupt fixed delay steps."""
        digest = hashlib.sha256(f"{session_seed}:{request_count}".encode()).digest()
        unit = int.from_bytes(digest[:4], "big") / float(0xFFFFFFFF)
        return round(0.75 + unit * 0.60, 3)
