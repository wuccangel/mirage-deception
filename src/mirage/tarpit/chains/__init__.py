"""Multi-stage simulation chains for L3 (Chains A..L)."""

from __future__ import annotations

from mirage.tarpit.chains.base import BaseChain, ChainContext, ChainOutcome
from mirage.tarpit.chains.biz_logic import BizLogicChain
from mirage.tarpit.chains.csrf import CsrfChain
from mirage.tarpit.chains.graphql import GraphqlChain
from mirage.tarpit.chains.jwt_idor import JwtIdorChain
from mirage.tarpit.chains.lfi import LfiChain
from mirage.tarpit.chains.nosql import NosqlChain
from mirage.tarpit.chains.oauth import OAuthChain
from mirage.tarpit.chains.sqli import SqliChain
from mirage.tarpit.chains.ssrf import SsrfChain
from mirage.tarpit.chains.ssti import SstiChain
from mirage.tarpit.chains.xss import XssChain
from mirage.tarpit.chains.xxe import XxeChain


def default_chains() -> list[BaseChain]:
    """Return all 12 L3 simulation chains in deterministic routing order.

    ``JwtIdorChain`` is placed first so its ``/api/v1/admin/*`` prefix takes
    precedence over broader path matchers, followed by ``SsrfChain`` and
    ``LfiChain`` ahead of ``SqliChain``, then Phase 4 chains E..L.
    """
    return [
        JwtIdorChain(),
        SsrfChain(),
        LfiChain(),
        SqliChain(),
        GraphqlChain(),
        SstiChain(),
        XxeChain(),
        BizLogicChain(),
        OAuthChain(),
        NosqlChain(),
        XssChain(),
        CsrfChain(),
    ]


__all__ = [
    "BaseChain",
    "BizLogicChain",
    "ChainContext",
    "ChainOutcome",
    "CsrfChain",
    "GraphqlChain",
    "JwtIdorChain",
    "LfiChain",
    "NosqlChain",
    "OAuthChain",
    "SqliChain",
    "SsrfChain",
    "SstiChain",
    "XssChain",
    "XxeChain",
    "default_chains",
]
