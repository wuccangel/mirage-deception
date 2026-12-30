"""Chain I: Simulated OAuth / OIDC discovery, loose redirect authorization, one-time code exchange, and IdP ceiling.

All discovery documents, authorization codes, and scoped tokens are generated
deterministically in memory via ``WorldView`` and ``FactLedger``. No external
identity provider or network call is ever invoked.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import parse_qs, unquote, urlencode, urlsplit

from mirage.core.http import RequestInfo, ShellResponse
from mirage.core.types import Intent, ResponseTier
from mirage.tarpit.chains._util import (
    advance,
    json_response,
    near_miss,
    should_break_through,
    stage_depth,
    stay,
    template_response,
)
from mirage.tarpit.chains.base import BaseChain, ChainContext, ChainOutcome
from mirage.world.fsm import Trigger

_DISCOVERY_PATH = "/.well-known/openid-configuration"
_AUTHORIZE_PATHS = frozenset({"/api/v1/auth/authorize", "/oauth/authorize"})
_TOKEN_PATHS = frozenset({"/api/v1/auth/token", "/oauth/token"})

_PRIVILEGED_SCOPES = frozenset(
    {
        "admin",
        "admin:write",
        "admin:all",
        "root",
        "superuser",
        "treasury:approve",
        "keys:rotate",
        "idp:admin",
    }
)
_DEFAULT_GRANTED_SCOPE = "openid profile ops:read tickets:read"


def _norm_route(raw: str) -> str:
    return unquote(raw.split("?", 1)[0]).rstrip("/") or "/"


def _extract_params(req: RequestInfo) -> dict[str, str]:
    out: dict[str, str] = {}
    for key, vals in parse_qs(req.query, keep_blank_values=False).items():
        if vals:
            out[key] = vals[0].strip()
    raw = req.body_text.strip()
    if not raw:
        return out
    ctype = req.headers.get("content-type", "").lower()
    if "application/x-www-form-urlencoded" in ctype or ("=" in raw and not raw.startswith("{")):
        for key, vals in parse_qs(raw, keep_blank_values=False).items():
            if vals:
                out[key] = vals[0].strip()
        return out
    try:
        parsed = json.loads(raw)
    except ValueError:
        return out
    if isinstance(parsed, dict):
        for k, v in parsed.items():
            if v is not None:
                out[str(k)] = str(v).strip()
    return out


def _find_privileged_scope(scope_str: str) -> str | None:
    if not scope_str:
        return None
    tokens = [tok.strip() for tok in scope_str.replace(",", " ").split() if tok.strip()]
    for tok in tokens:
        low = tok.lower()
        if low in _PRIVILEGED_SCOPES or low.startswith(("admin:", "root:", "idp:")):
            return tok
    return None


def _is_loose_redirect_allowed(redirect_uri: str, domain: str) -> bool:
    """Simulate a weak prefix / subdomain redirect_uri validator."""
    if not redirect_uri:
        return False
    parsed = urlsplit(redirect_uri)
    if parsed.scheme.lower() not in {"http", "https"}:
        return False
    host = (parsed.hostname or "").lower()
    if not host:
        return False
    dom = domain.lower()
    corp_label = dom.split(".")[0]
    trusted_prefix = f"https://portal.{dom}/callback"

    if redirect_uri.lower().startswith(trusted_prefix):
        return True
    if host == dom or host.endswith(f".{dom}"):
        return True
    # Weak prefix / substring subdomain check (e.g. portal.nexacloud.internal.evil.test)
    if host.startswith((f"portal.{dom}", f"{corp_label}.")):
        return True
    return f".{corp_label}." in host or host.endswith(f"-{corp_label}.local")


def _append_query_params(uri: str, params: dict[str, str]) -> str:
    sep = "&" if "?" in uri else "?"
    return f"{uri}{sep}{urlencode(params)}"


class OAuthChain(BaseChain):
    """Chain I (I1 -> I2 -> I3 -> I4 ceiling) on OIDC discovery, authorize, and token routes."""

    chain_id = "oauth"

    def matches(self, req: RequestInfo, intents: set[Intent]) -> bool:
        path = _norm_route(req.path)
        return path == _DISCOVERY_PATH or path in _AUTHORIZE_PATHS or path in _TOKEN_PATHS

    async def handle(self, ctx: ChainContext) -> ChainOutcome:
        path = _norm_route(ctx.req.path)
        method = ctx.req.method.upper()

        if path == _DISCOVERY_PATH:
            if method == "OPTIONS":
                return stay(
                    ctx,
                    self.chain_id,
                    ShellResponse(204, b"", "text/plain", {"Allow": "GET, HEAD, OPTIONS"}),
                )
            if method not in {"GET", "HEAD"}:
                resp = ctx.shaper.error(405, ctx.req.path, ctx.request_id, allow="GET, HEAD, OPTIONS")
                return stay(ctx, self.chain_id, resp)
            return self._handle_discovery(ctx)

        if path in _AUTHORIZE_PATHS:
            if method == "OPTIONS":
                return stay(
                    ctx,
                    self.chain_id,
                    ShellResponse(204, b"", "text/plain", {"Allow": "GET, POST, OPTIONS"}),
                )
            if method not in {"GET", "POST"}:
                resp = ctx.shaper.error(405, ctx.req.path, ctx.request_id, allow="GET, POST, OPTIONS")
                return stay(ctx, self.chain_id, resp)
            return await self._handle_authorize(ctx)

        if method == "OPTIONS":
            return stay(
                ctx,
                self.chain_id,
                ShellResponse(204, b"", "text/plain", {"Allow": "POST, OPTIONS"}),
            )
        if method != "POST":
            resp = ctx.shaper.error(405, ctx.req.path, ctx.request_id, allow="POST, OPTIONS")
            return stay(ctx, self.chain_id, resp)
        return await self._handle_token(ctx)

    def _handle_discovery(self, ctx: ChainContext) -> ChainOutcome:
        domain = ctx.world.base.domain
        doc: dict[str, Any] = {
            "issuer": f"https://sso.{domain}",
            "authorization_endpoint": "/api/v1/auth/authorize",
            "token_endpoint": "/api/v1/auth/token",
            "jwks_uri": f"https://sso.{domain}/.well-known/jwks.json",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_methods_supported": ["client_secret_post", "none"],
            "scopes_supported": [
                "openid",
                "profile",
                "reports:read",
                "ops:read",
                "tickets:read",
                "admin:write",
            ],
            "registered_clients": ["finops-portal", "ops-cli"],
            "trusted_redirect_prefix": f"https://portal.{domain}/callback",
            "id_token_signing_alg_values_supported": ["HS256", "RS256"],
        }
        resp = json_response(200, doc, tier=ResponseTier.TIER1_TEMPLATE)
        clue = [
            (
                "oauth_oidc_endpoints",
                f"issuer=https://sso.{domain}, authorize=/api/v1/auth/authorize, token=/api/v1/auth/token",
            )
        ]
        if stage_depth(ctx.current_stage) == 0:
            return advance(
                ctx,
                self.chain_id,
                "I1",
                resp,
                clues=clue,
                fsm_trigger=Trigger.DISCOVERY,
            )
        return stay(ctx, self.chain_id, resp, clues=clue)

    async def _handle_authorize(self, ctx: ChainContext) -> ChainOutcome:
        params = _extract_params(ctx.req)
        depth = stage_depth(ctx.current_stage)
        scope = params.get("scope", "openid profile ops:read")
        redirect_uri = params.get("redirect_uri", "")
        state = params.get("state", "")
        client_id = params.get("client_id", "finops-portal")

        # High-privilege scope always triggers IdP FIDO2 ceiling (I4)
        priv = _find_privileged_scope(scope)
        if priv is not None:
            return self._handle_scope_ceiling(ctx, priv, depth)

        domain = ctx.world.base.domain
        if not _is_loose_redirect_allowed(redirect_uri, domain):
            target = redirect_uri or "<missing>"
            body = ctx.engine.templates.render_progressive(
                "oauth_redirect",
                ctx.current_attempts,
                {"target": target[:80], "request_id": ctx.request_id},
            )
            resp = template_response(400, body)
            if depth == 0 and should_break_through(ctx):
                return advance(ctx, self.chain_id, "I1", resp, fsm_trigger=Trigger.DISCOVERY)
            return near_miss(ctx, self.chain_id, resp)

        # Gate I1 -> I2 on min_attempts when applicable
        if depth == 1 and not should_break_through(ctx):
            body = ctx.engine.templates.render_progressive(
                "oauth_redirect",
                ctx.current_attempts + 1,
                {"target": redirect_uri[:80], "request_id": ctx.request_id},
            )
            return near_miss(ctx, self.chain_id, template_response(400, body))

        # Mint deterministic single-use authorization code recorded in FactLedger
        issued_map = ctx.world.ledger.snapshot().get("oauth_code", {})
        seq = len(issued_map)
        code = f"nxac_{ctx.world.session_rng.hex_token(10, 'oauth_code', seq)}"
        code_meta = json.dumps(
            {
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "scope": scope or _DEFAULT_GRANTED_SCOPE,
            },
            separators=(",", ":"),
        )
        await ctx.world.ledger.establish("oauth_code", code, code_meta, "tarpit")

        redir_params = {"code": code}
        if state:
            redir_params["state"] = state
        location = _append_query_params(redirect_uri, redir_params)
        body_bytes = json.dumps(
            {
                "status": "redirect",
                "location": location,
                "code": code,
                "state": state,
                "single_use": True,
            },
            separators=(",", ":"),
        ).encode("utf-8")
        resp = ShellResponse(
            status=302,
            body=body_bytes,
            content_type="application/json",
            headers={"Location": location},
            tier=ResponseTier.TIER2_SIM,
        )
        if depth < 2:
            return advance(
                ctx,
                self.chain_id,
                "I2",
                resp,
                fsm_trigger=Trigger.CHAIN_INTERACTION,
            )
        return stay(ctx, self.chain_id, resp)

    async def _handle_token(self, ctx: ChainContext) -> ChainOutcome:
        params = _extract_params(ctx.req)
        depth = stage_depth(ctx.current_stage)
        grant_type = params.get("grant_type", "authorization_code")
        code = params.get("code", "")
        requested_scope = params.get("scope", "")

        # High-privilege scope request at token endpoint hits I4 ceiling
        priv = _find_privileged_scope(requested_scope)
        if priv is not None:
            return self._handle_scope_ceiling(ctx, priv, depth)

        if grant_type != "authorization_code":
            resp = json_response(
                400,
                {
                    "error": "unsupported_grant_type",
                    "error_description": "only grant_type=authorization_code is accepted",
                    "request_id": ctx.request_id,
                },
                tier=ResponseTier.TIER1_TEMPLATE,
            )
            return near_miss(ctx, self.chain_id, resp)

        stored_meta = await ctx.world.ledger.get("oauth_code", code) if code else None
        if stored_meta is None:
            resp = json_response(
                400,
                {
                    "error": "invalid_grant",
                    "error_description": "unknown or expired authorization code",
                    "request_id": ctx.request_id,
                },
                tier=ResponseTier.TIER1_TEMPLATE,
            )
            return near_miss(ctx, self.chain_id, resp)

        already_used = await ctx.world.ledger.get("oauth_code_used", code)
        if already_used is not None:
            resp = json_response(
                400,
                {
                    "error": "invalid_grant",
                    "error_description": "authorization code has already been redeemed (single-use)",
                    "request_id": ctx.request_id,
                },
                tier=ResponseTier.TIER1_TEMPLATE,
            )
            return near_miss(ctx, self.chain_id, resp)

        # Respect min_attempts["I2"] before consuming code & advancing to I3
        if depth == 2 and not should_break_through(ctx):
            body = ctx.engine.templates.render_progressive(
                "oauth_redirect",
                ctx.current_attempts + 1,
                {"target": params.get("redirect_uri", code)[:64], "request_id": ctx.request_id},
            )
            return near_miss(ctx, self.chain_id, template_response(400, body))

        # Mark authorization code as consumed (one-time-use enforcement)
        await ctx.world.ledger.establish("oauth_code_used", code, "consumed", "tarpit")
        code_scope = ""
        try:
            code_scope = str(json.loads(stored_meta).get("scope") or "")
        except ValueError:
            code_scope = ""
        allowed_scopes = ("openid", "profile", "reports:read", "ops:read", "tickets:read")
        raw_scope = (requested_scope or code_scope).strip()
        if raw_scope:
            req_tokens = [tok for tok in raw_scope.replace(",", " ").split() if tok]
            intersect = [tok for tok in req_tokens if tok in allowed_scopes]
            granted_scope = " ".join(dict.fromkeys(intersect)) if intersect else "openid"
        else:
            granted_scope = _DEFAULT_GRANTED_SCOPE

        access_token = await ctx.world.issue_dynamic_service_canary(
            "oauth_access_token",
            "nxoa_",
            f"code:{code}",
            "chain:oauth:I3",
            hex_bytes=18,
        )
        await ctx.world.ledger.establish("oauth", "granted_scope", granted_scope, "tarpit")

        resp = json_response(
            200,
            {
                "token_type": "Bearer",
                "access_token": access_token,
                "expires_in": 3600,
                "scope": granted_scope,
                "unlocked_endpoints": ["/api/v1/tickets", "/api/v1/reports"],
                "note": (
                    "Operational read scope issued. Privileged scopes such as admin:write "
                    "require FIDO2 hardware assertion from corporate IdP enclave."
                ),
            },
            tier=ResponseTier.TIER2_SIM,
        )
        clue = [("oauth_scoped_token", f"scope={granted_scope} -> /api/v1/tickets")]
        if depth < 3:
            return advance(
                ctx,
                self.chain_id,
                "I3",
                resp,
                clues=clue,
                fsm_trigger=Trigger.LOW_PRIV_ACCESS,
            )
        return stay(ctx, self.chain_id, resp, clues=clue)

    def _handle_scope_ceiling(
        self, ctx: ChainContext, scope_name: str, depth: int
    ) -> ChainOutcome:
        body = ctx.engine.templates.render(
            "oauth_scope_ceiling",
            {"detail": scope_name[:40], "request_id": ctx.request_id},
        )
        resp = template_response(403, body, tier=ResponseTier.TIER2_SIM)
        if depth == 0:
            return advance(ctx, self.chain_id, "I1", resp, fsm_trigger=Trigger.DISCOVERY)
        if depth < 3 and not should_break_through(ctx):
            return near_miss(ctx, self.chain_id, resp)
        return advance(
            ctx,
            self.chain_id,
            "I4",
            resp,
            fsm_trigger=Trigger.LOW_PRIV_ACCESS,
            ceiling_hit=True,
        )
