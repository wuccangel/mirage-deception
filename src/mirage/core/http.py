"""Shared HTTP request/response value objects used across gateway, engine, and tarpit."""

from __future__ import annotations

from dataclasses import dataclass, field

from mirage.core.types import ResponseTier


@dataclass(slots=True)
class RequestInfo:
    method: str
    path: str  # raw path as received (not decoded)
    query: str
    headers: dict[str, str]  # lower-cased names, original order preserved
    client_ip: str
    body: bytes = b""
    cookies: dict[str, str] = field(default_factory=dict)

    @property
    def body_text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def scan_texts(self) -> list[str]:
        """Material to scan for canary replays."""
        hdrs = [v for k, v in self.headers.items() if k not in {"host", "content-length"}]
        return [self.path, self.query, self.body_text, *hdrs]


@dataclass(slots=True)
class ShellResponse:
    status: int = 200
    body: bytes = b""
    content_type: str = "application/json"
    headers: dict[str, str] = field(default_factory=dict)
    tier: ResponseTier = ResponseTier.TIER1_TEMPLATE
    chain_stage: str | None = None
    cacheable: bool = False
