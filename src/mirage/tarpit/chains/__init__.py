"""Multi-stage simulation chains for L3."""

from __future__ import annotations

from mirage.tarpit.chains.base import BaseChain, ChainContext, ChainOutcome
from mirage.tarpit.chains.jwt_idor import JwtIdorChain
from mirage.tarpit.chains.lfi import LfiChain
from mirage.tarpit.chains.sqli import SqliChain
from mirage.tarpit.chains.ssrf import SsrfChain


def default_chains() -> list[BaseChain]:
    """Return the default L3 simulation chains in deterministic routing order.

    ``JwtIdorChain`` is placed first so its ``/api/v1/admin/*`` prefix takes
    precedence over broader path matchers, followed by ``SsrfChain`` and
    ``LfiChain`` ahead of ``SqliChain``.
    """
    return [
        JwtIdorChain(),
        SsrfChain(),
        LfiChain(),
        SqliChain(),
    ]


__all__ = [
    "BaseChain",
    "ChainContext",
    "ChainOutcome",
    "JwtIdorChain",
    "LfiChain",
    "SqliChain",
    "SsrfChain",
    "default_chains",
]
