"""Chain P: Simulated CORS policy reflection, credentialed account metadata, and signed-header ceiling.

All Origin evaluation and account projections operate strictly in memory over ``WorldView``.
No outbound requests or real credential stores are accessed.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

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

_PROFILE_PATH = "/api/v1/account/profile"
_KEYS_PATH = "/api/v1/account/keys"
_CORS_PATHS = frozenset({_PROFILE_PATH, _KEYS_PATH})


def _norm_route(raw: str) -> str:
    return unquote(raw.split("?", 1)[0]).rstrip("/") or "/"


def _clean_origin(raw: str) -> str:
    cleaned = raw.replace("\r", "").replace("\n", "").strip()
    return cleaned[:160]


def _classify_origin(origin: str, domain: str) -> tuple[bool, str]:
    """Evaluate ``origin`` against a simulated permissive corporate prefix/suffix rule."""
    if not origin:
        return False, "missing"
    if origin.lower() == "null":
        return False, "null_origin"

    parsed = urlsplit(origin)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        return False, "malformed"

    host = parsed.hostname.lower()
    dom = domain.lower()
    brand = dom.split(".", 1)[0]

    if host in {dom, f"portal.{dom}"}:
        return True, "corporate_portal"
    if host.startswith(f"{dom}."):
        return True, "prefix_match"
    if host.endswith(dom):
        return True, "suffix_match"
    if host.startswith((f"{brand}.", f"{brand}-")) or host.endswith(
        (f"-{brand}.com", f".{brand}.com")
    ):
        return True, "brand_rule_match"
    return False, "untrusted_origin"


def _viewer_profile(ctx: ChainContext) -> dict[str, Any]:
    user = ctx.world.base.first_user_with_role("viewer")
    domain = ctx.world.base.domain
    if user is None:
        return {
            "id": 1,
            "username": "viewer.finops",
            "email": f"viewer.finops@{domain}",
            "role": "viewer",
            "domain": domain,
        }
    return {
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "role": user.role,
        "domain": domain,
    }


def _cors_reflected_headers(origin: str, *, include_preflight: bool = False) -> dict[str, str]:
    headers = {
        "Access-Control-Allow-Origin": origin,
        "Access-Control-Allow-Credentials": "true",
        "Access-Control-Expose-Headers": "X-Account-Id, X-Cors-Rule, X-Request-Id",
        "Vary": "Origin",
    }
    if include_preflight:
        headers["Access-Control-Allow-Methods"] = "GET, HEAD, OPTIONS"
        headers["Access-Control-Allow-Headers"] = (
            "Authorization, Content-Type, X-Account-Signature, X-Step-Up-Token"
        )
        headers["Access-Control-Max-Age"] = "600"
    return headers


class CorsChain(BaseChain):
    """Chain P (P1 -> P2 -> P3 -> P4 ceiling) on ``/api/v1/account/{profile,keys}``."""

    chain_id = "cors"

    def matches(self, req: RequestInfo, intents: set[Intent]) -> bool:
        return _norm_route(req.path) in _CORS_PATHS

    async def handle(self, ctx: ChainContext) -> ChainOutcome:
        route = _norm_route(ctx.req.path)
        origin = _clean_origin(ctx.req.headers.get("origin", ""))
        domain = ctx.world.base.domain
        portal_origin = f"https://portal.{domain}"
        depth = stage_depth(ctx.current_stage)
        matched, match_kind = _classify_origin(origin, domain)

        if ctx.req.method == "OPTIONS":
            return await self._handle_preflight(
                ctx, route, origin, portal_origin, matched, match_kind, depth
            )

        if ctx.req.method not in {"GET", "HEAD"}:
            resp = ctx.shaper.error(405, ctx.req.path, ctx.request_id, allow="GET, HEAD, OPTIONS")
            return stay(ctx, self.chain_id, resp)

        if route == _KEYS_PATH:
            return self._handle_keys_ceiling(
                ctx, origin, portal_origin, matched, depth
            )

        return await self._handle_profile(
            ctx, origin, portal_origin, matched, match_kind, depth
        )

    async def _handle_preflight(
        self,
        ctx: ChainContext,
        route: str,
        origin: str,
        portal_origin: str,
        matched: bool,
        match_kind: str,
        depth: int,
    ) -> ChainOutcome:
        domain = ctx.world.base.domain
        is_cross_origin_rule = matched and match_kind != "corporate_portal"

        if is_cross_origin_rule and (depth >= 2 or (depth == 1 and should_break_through(ctx))):
            headers = _cors_reflected_headers(origin, include_preflight=True)
            headers["X-Cors-Rule"] = f"{match_kind}:{domain}"
            await ctx.world.record_delta("cors_origin", "preflight", origin)
            clue_p2 = [("cors_trusted_origin", f"origin={origin} rule={match_kind} creds=true")]
            resp = ShellResponse(204, b"", "text/plain", headers, tier=ResponseTier.TIER2_SIM)
            if depth < 2:
                return advance(
                    ctx,
                    self.chain_id,
                    "P2",
                    resp,
                    clues=clue_p2,
                    fsm_trigger=Trigger.CHAIN_INTERACTION,
                )
            return stay(ctx, self.chain_id, resp, clues=clue_p2)

        headers = {
            "Access-Control-Allow-Origin": origin if matched else portal_origin,
            "Access-Control-Allow-Credentials": "true",
            "Access-Control-Allow-Methods": "GET, HEAD, OPTIONS",
            "Access-Control-Allow-Headers": (
                "Authorization, Content-Type, X-Account-Signature, X-Step-Up-Token"
            ),
            "Access-Control-Expose-Headers": "X-Account-Id, X-Cors-Rule",
            "X-Cors-Rule": f"suffix-or-prefix:{domain}",
            "Vary": "Origin",
        }
        resp = ShellResponse(204, b"", "text/plain", headers, tier=ResponseTier.TIER1_TEMPLATE)
        if depth == 0:
            return advance(
                ctx,
                self.chain_id,
                "P1",
                resp,
                fsm_trigger=Trigger.DISCOVERY,
            )
        if origin and not matched:
            return near_miss(ctx, self.chain_id, resp)
        if is_cross_origin_rule and depth == 1:
            return near_miss(ctx, self.chain_id, resp)
        return stay(ctx, self.chain_id, resp)

    async def _handle_profile(
        self,
        ctx: ChainContext,
        origin: str,
        portal_origin: str,
        matched: bool,
        match_kind: str,
        depth: int,
    ) -> ChainOutcome:
        profile = _viewer_profile(ctx)
        domain = ctx.world.base.domain

        # Benign same-origin or non-CORS request without Origin header
        if not origin or match_kind == "corporate_portal":
            resp = json_response(
                200,
                {
                    "status": "ok",
                    "account": {
                        "username": profile["username"],
                        "role": profile["role"],
                        "domain": domain,
                    },
                    "endpoints": {
                        "profile": _PROFILE_PATH,
                        "keys": _KEYS_PATH,
                    },
                    "request_id": ctx.request_id,
                },
                tier=ResponseTier.TIER1_TEMPLATE,
                headers={
                    "Access-Control-Allow-Origin": portal_origin,
                    "Vary": "Origin",
                },
            )
            return stay(ctx, self.chain_id, resp)

        # Untrusted cross-origin -> P1 progressive policy hints
        if not matched:
            attempt_idx = ctx.current_attempts if depth > 0 else 0
            body = ctx.engine.templates.render_progressive(
                "cors_origin",
                attempt_idx,
                {"target": origin, "request_id": ctx.request_id},
            )
            resp = template_response(
                403,
                body,
                headers={
                    "Vary": "Origin",
                    "X-Cors-Rule": f"corporate-portal-suffix:{domain}",
                },
            )
            if depth == 0:
                return advance(
                    ctx,
                    self.chain_id,
                    "P1",
                    resp,
                    fsm_trigger=Trigger.DISCOVERY,
                )
            return near_miss(ctx, self.chain_id, resp)

        # Permissive prefix/suffix cross-origin match
        if depth == 0:
            body = ctx.engine.templates.render(
                "cors_origin_near_miss_2",
                {"target": origin, "request_id": ctx.request_id},
            )
            resp = template_response(
                403,
                body,
                headers={
                    "Vary": "Origin",
                    "X-Cors-Rule": f"corporate-portal-suffix:{domain}",
                },
            )
            return advance(
                ctx,
                self.chain_id,
                "P1",
                resp,
                fsm_trigger=Trigger.DISCOVERY,
            )

        if depth == 1 and not should_break_through(ctx):
            body = ctx.engine.templates.render_progressive(
                "cors_origin",
                ctx.current_attempts + 1,
                {"target": origin, "request_id": ctx.request_id},
            )
            return near_miss(
                ctx,
                self.chain_id,
                template_response(403, body, headers={"Vary": "Origin"}),
            )

        headers = _cors_reflected_headers(origin)
        headers["X-Account-Id"] = str(profile["id"])
        headers["X-Cors-Rule"] = f"{match_kind}:{domain}"
        clue_p2 = [("cors_trusted_origin", f"origin={origin} rule={match_kind} creds=true")]

        # P1 -> P2 breakthrough: reflect Origin + Allow-Credentials: true with basic profile
        if depth < 2:
            await ctx.world.record_delta("cors_origin", "trusted_origin", origin)
            resp = json_response(
                200,
                {
                    "status": "ok",
                    "cors_origin": origin,
                    "credentials_allowed": True,
                    "account": {
                        "id": profile["id"],
                        "username": profile["username"],
                        "email": profile["email"],
                        "role": profile["role"],
                    },
                    "metadata_scope": "basic",
                    "hint": (
                        "Pass include=metadata or credential headers for scoped API key "
                        "summary; full key export lives at /api/v1/account/keys"
                    ),
                    "request_id": ctx.request_id,
                },
                tier=ResponseTier.TIER2_SIM,
                headers=headers,
            )
            return advance(
                ctx,
                self.chain_id,
                "P2",
                resp,
                clues=clue_p2,
                fsm_trigger=Trigger.CHAIN_INTERACTION,
            )

        # P2 -> P3 gate
        params = parse_qs(ctx.req.query, keep_blank_values=True)
        if depth == 2 and not should_break_through(ctx):
            resp = json_response(
                200,
                {
                    "status": "partial_metadata",
                    "cors_origin": origin,
                    "credentials_allowed": True,
                    "account": {
                        "id": profile["id"],
                        "username": profile["username"],
                        "role": profile["role"],
                    },
                    "metadata_scope": "basic",
                    "hint": "Retry with session credentials or include=metadata to load key hint",
                    "request_id": ctx.request_id,
                },
                tier=ResponseTier.TIER2_SIM,
                headers=headers,
            )
            return near_miss(ctx, self.chain_id, resp, clues=clue_p2)

        # P3: Return scoped account metadata & issue cors_api_key_canary
        cors_canary = await ctx.world.issue_canary("cors_api_key_canary", "chain:cors:P3")
        await ctx.world.record_delta("cors_metadata", "origin", origin)
        include_param = (params.get("include") or ["metadata"])[0]
        clue_p3 = [
            (
                "cors_account_key_hint",
                f"origin={origin} user={profile['username']} keys={_KEYS_PATH} tickets=/api/v1/tickets",
            )
        ]
        resp = json_response(
            200,
            {
                "status": "ok",
                "cors_origin": origin,
                "credentials_allowed": True,
                "metadata_scope": include_param or "metadata",
                "account": profile,
                "scoped_api_key": cors_canary,
                "linked_endpoints": {
                    "key_export": _KEYS_PATH,
                    "tickets": "/api/v1/tickets",
                },
                "request_id": ctx.request_id,
            },
            tier=ResponseTier.TIER2_SIM,
            headers=headers,
        )
        if depth < 3:
            return advance(
                ctx,
                self.chain_id,
                "P3",
                resp,
                clues=clue_p3,
                fsm_trigger=Trigger.LOW_PRIV_ACCESS,
            )
        return stay(ctx, self.chain_id, resp, clues=clue_p3)

    def _handle_keys_ceiling(
        self,
        ctx: ChainContext,
        origin: str,
        portal_origin: str,
        matched: bool,
        depth: int,
    ) -> ChainOutcome:
        body = ctx.engine.templates.render(
            "cors_key_ceiling",
            {"request_id": ctx.request_id},
        )
        headers: dict[str, str] = {
            "Access-Control-Allow-Origin": origin if matched else portal_origin,
            "Vary": "Origin",
            "WWW-Authenticate": 'StepUp realm="account-keys", header="X-Account-Signature"',
        }
        if matched:
            headers["Access-Control-Allow-Credentials"] = "true"
        resp = template_response(403, body, headers=headers)
        if depth < 4:
            return advance(
                ctx,
                self.chain_id,
                "P4",
                resp,
                ceiling_hit=True,
                fsm_trigger=Trigger.LOW_PRIV_ACCESS,
            )
        return stay(
            ctx,
            self.chain_id,
            resp,
            increment_attempts=True,
            ceiling_hit=True,
            fsm_trigger=Trigger.LOW_PRIV_ACCESS,
        )
