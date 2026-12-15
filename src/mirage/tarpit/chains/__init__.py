"""Multi-stage simulation chains for L3 (Chains A..P)."""

from __future__ import annotations

from mirage.tarpit.chains.base import BaseChain, ChainContext, ChainOutcome
from mirage.tarpit.chains.biz_logic import BizLogicChain
from mirage.tarpit.chains.cmdi import CmdiChain
from mirage.tarpit.chains.cors import CorsChain
from mirage.tarpit.chains.csrf import CsrfChain
from mirage.tarpit.chains.deserialization import DeserializationChain
from mirage.tarpit.chains.file_upload import FileUploadChain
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
    """Return all 16 L3 simulation chains in deterministic routing order.

    ``JwtIdorChain`` is placed first so its ``/api/v1/admin/*`` prefix takes
    precedence over broader path matchers, followed by ``SsrfChain`` and
    ``LfiChain`` ahead of ``SqliChain``, Phase 4 chains E..L, and Phase 5
    chains M..P.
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
        CmdiChain(),
        FileUploadChain(),
        DeserializationChain(),
        CorsChain(),
    ]


__all__ = [
    "BaseChain",
    "BizLogicChain",
    "ChainContext",
    "ChainOutcome",
    "CmdiChain",
    "CorsChain",
    "CsrfChain",
    "DeserializationChain",
    "FileUploadChain",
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
