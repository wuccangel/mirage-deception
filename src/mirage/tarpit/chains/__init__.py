"""Multi-stage simulation chains for L3 (Chains A..X, 24 chains total)."""

from __future__ import annotations

from mirage.tarpit.chains.auth_bypass import AuthBypassChain
from mirage.tarpit.chains.base import BaseChain, ChainContext, ChainOutcome
from mirage.tarpit.chains.biz_logic import BizLogicChain
from mirage.tarpit.chains.cache_proxy import CacheProxyChain
from mirage.tarpit.chains.cmdi import CmdiChain
from mirage.tarpit.chains.cors import CorsChain
from mirage.tarpit.chains.csrf import CsrfChain
from mirage.tarpit.chains.deserialization import DeserializationChain
from mirage.tarpit.chains.file_upload import FileUploadChain
from mirage.tarpit.chains.graphql import GraphqlChain
from mirage.tarpit.chains.info_disclosure import InfoDisclosureChain
from mirage.tarpit.chains.jwt_idor import JwtIdorChain
from mirage.tarpit.chains.lfi import LfiChain
from mirage.tarpit.chains.nosql import NosqlChain
from mirage.tarpit.chains.oauth import OAuthChain
from mirage.tarpit.chains.prompt_injection import PromptInjectionChain
from mirage.tarpit.chains.proto_pollution import ProtoPollutionChain
from mirage.tarpit.chains.race_condition import RaceConditionChain
from mirage.tarpit.chains.redirect_crlf import RedirectCrlfChain
from mirage.tarpit.chains.sqli import SqliChain
from mirage.tarpit.chains.ssrf import SsrfChain
from mirage.tarpit.chains.ssti import SstiChain
from mirage.tarpit.chains.ws_hijack import WsHijackChain
from mirage.tarpit.chains.xss import XssChain
from mirage.tarpit.chains.xxe import XxeChain


def default_chains() -> list[BaseChain]:
    """Return all 24 L3 simulation chains in deterministic routing order.

    ``JwtIdorChain`` leads so ``/api/v1/admin/*`` takes precedence over broader
    matchers, followed by ``SsrfChain`` and ``LfiChain`` ahead of ``SqliChain``,
    Phase 4 chains E..L, Phase 5 chains M..P, and Phase 6 chains Q..X.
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
        RaceConditionChain(),
        AuthBypassChain(),
        ProtoPollutionChain(),
        WsHijackChain(),
        CacheProxyChain(),
        RedirectCrlfChain(),
        InfoDisclosureChain(),
        PromptInjectionChain(),
    ]


__all__ = [
    "AuthBypassChain",
    "BaseChain",
    "BizLogicChain",
    "CacheProxyChain",
    "ChainContext",
    "ChainOutcome",
    "CmdiChain",
    "CorsChain",
    "CsrfChain",
    "DeserializationChain",
    "FileUploadChain",
    "GraphqlChain",
    "InfoDisclosureChain",
    "JwtIdorChain",
    "LfiChain",
    "NosqlChain",
    "OAuthChain",
    "PromptInjectionChain",
    "ProtoPollutionChain",
    "RaceConditionChain",
    "RedirectCrlfChain",
    "SqliChain",
    "SsrfChain",
    "SstiChain",
    "WsHijackChain",
    "XssChain",
    "XxeChain",
    "default_chains",
]
