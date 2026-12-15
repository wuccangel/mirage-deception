"""Chain V: Simulated redirect allowlist & header-boundary reflection, state canary, and ceiling.

Evaluates redirect destinations strictly in memory while stripping CR/LF characters from
actual HTTP headers to prevent real response splitting. Links naturally to Chains I and K.
"""

from __future__ import annotations

from urllib.parse import parse_qs, unquote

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

_REDIRECT_PATH = "/api/v1/redirect"
_TARGET_KEYS = ("next", "url", "target", "return_to", "return_url", "continue", "dest")
_CRED_HANDOFF_KEYS = frozenset(
    {"attach_token", "forward_jwt", "include_cookie", "token_handoff", "handoff_session"}
)


def _norm_route(raw: str) -> str:
    return unquote(raw.split("?", 1)[0]).rstrip("/") or "/"


def _sanitize_header_value(raw: str) -> str:
    return raw.replace("\r", "").replace("\n", "").strip()[:200]


def _extract_redirect_params(req: RequestInfo) -> tuple[str, bool, bool]:
    """Return ``(raw_target, has_boundary_or_trace_probe, requests_cred_handoff)``."""
    params = parse_qs(req.query, keep_blank_values=True)
    target = ""
    for k in _TARGET_KEYS:
        if params.get(k) and params[k][0].strip():
            target = params[k][0].strip()
            break

    cred_handoff = any(
        k.lower() in _CRED_HANDOFF_KEYS and bool(v and v[0].strip())
        for k, v in params.items()
    )
    has_crlf_marker = (
        "\r" in target
        or "\n" in target
        or "%0d" in req.query.lower()
        or "%0a" in req.query.lower()
    )
    has_trace_param = bool(
        params.get("ref")
        or params.get("callback_trace")
        or params.get("header_preview")
        or has_crlf_marker
    )
    return target, has_trace_param, cred_handoff


class RedirectCrlfChain(BaseChain):
    """Chain V (V1 -> V2 -> V3 -> V4 ceiling) on ``/api/v1/redirect``."""

    chain_id = "redirect_crlf"

    def matches(self, req: RequestInfo, intents: set[Intent]) -> bool:
        return _norm_route(req.path) == _REDIRECT_PATH

    async def handle(self, ctx: ChainContext) -> ChainOutcome:
        if ctx.req.method == "OPTIONS":
            resp = ShellResponse(204, b"", "text/plain", {"Allow": "GET, HEAD, OPTIONS"})
            return stay(ctx, self.chain_id, resp)
        if ctx.req.method not in {"GET", "HEAD"}:
            resp = ctx.shaper.error(405, ctx.req.path, ctx.request_id, allow="GET, HEAD, OPTIONS")
            return stay(ctx, self.chain_id, resp)

        raw_target, has_trace_probe, cred_handoff = _extract_redirect_params(ctx.req)
        depth = stage_depth(ctx.current_stage)
        domain = ctx.world.base.domain

        # Priority 1: Credential/token handoff across redirect -> V4 server-bound state ceiling
        if cred_handoff or "admin_token" in raw_target.lower():
            return self._handle_state_ceiling(ctx, depth)

        clean_target = _sanitize_header_value(raw_target) or "/"

        # Benign strictly relative local path (starts with single '/' and no CR/LF/trace probe)
        if (
            clean_target.startswith("/")
            and not clean_target.startswith("//")
            and not has_trace_probe
        ):
            resp = json_response(
                302,
                {
                    "status": "redirect",
                    "location": clean_target,
                    "request_id": ctx.request_id,
                },
                tier=ResponseTier.TIER1_TEMPLATE,
                headers={"Location": clean_target},
            )
            return stay(ctx, self.chain_id, resp)

        # Permissive corporate substring check (simulates unanchored domain substring allowlist)
        matches_substring = domain.lower() in clean_target.lower()

        if not matches_substring:
            attempt_idx = ctx.current_attempts if depth > 0 else 0
            body = ctx.engine.templates.render_progressive(
                "redirect_target",
                attempt_idx,
                {"target": clean_target[:64], "request_id": ctx.request_id},
            )
            resp = template_response(400, body)
            if depth == 0:
                return advance(
                    ctx,
                    self.chain_id,
                    "V1",
                    resp,
                    fsm_trigger=Trigger.DISCOVERY,
                )
            return near_miss(ctx, self.chain_id, resp)

        # Matched permissive corporate substring
        if depth == 0:
            body = ctx.engine.templates.render(
                "redirect_target_near_miss_2",
                {"target": clean_target[:64], "request_id": ctx.request_id},
            )
            return advance(
                ctx,
                self.chain_id,
                "V1",
                template_response(400, body),
                fsm_trigger=Trigger.DISCOVERY,
            )

        if depth == 1 and not should_break_through(ctx):
            body = ctx.engine.templates.render_progressive(
                "redirect_target",
                ctx.current_attempts + 1,
                {"target": clean_target[:64], "request_id": ctx.request_id},
            )
            return near_miss(ctx, self.chain_id, template_response(400, body))

        clue_v2 = [
            (
                "redirect_allowlist_rule",
                f"substring={domain} oauth_authorize=/api/v1/auth/authorize",
            )
        ]

        # Enter V2 on substring bypass before boundary/callback trace (or at depth < 2)
        if depth < 2 or not has_trace_probe:
            resp = json_response(
                302,
                {
                    "status": "redirect",
                    "location": clean_target,
                    "policy_match": f"substring:{domain}",
                    "callback_hint": (
                        "Pass callback_trace=1 or ref parameter to inspect redirect "
                        "header boundary envelope"
                    ),
                    "linked_oauth_endpoint": "/api/v1/auth/authorize",
                    "request_id": ctx.request_id,
                },
                tier=ResponseTier.TIER2_SIM,
                headers={"Location": clean_target, "X-Redirect-Policy": f"substring:{domain}"},
            )
            if depth < 2:
                return advance(
                    ctx,
                    self.chain_id,
                    "V2",
                    resp,
                    clues=clue_v2,
                    fsm_trigger=Trigger.CHAIN_INTERACTION,
                )
            return near_miss(ctx, self.chain_id, resp, clues=clue_v2)

        # V2 -> V3 gate
        if depth == 2 and not should_break_through(ctx):
            resp = json_response(
                302,
                {
                    "status": "redirect_trace_pending",
                    "location": clean_target,
                    "hint": "Retry redirect with callback_trace=1 to capture state receipt",
                    "request_id": ctx.request_id,
                },
                tier=ResponseTier.TIER2_SIM,
                headers={"Location": clean_target},
            )
            return near_miss(ctx, self.chain_id, resp, clues=clue_v2)

        # V3: Header-boundary & callback reflection trace + redirect_state_canary
        redir_canary = await ctx.world.issue_canary(
            "redirect_state_canary", "chain:redirect_crlf:V3"
        )
        await ctx.world.record_delta("redirect_trace", "last_target", clean_target)
        clue_v3 = [
            (
                "redirect_callback_trace",
                "redirect=/api/v1/redirect oauth=/api/v1/auth/authorize search=/api/v1/search",
            )
        ]
        resp = json_response(
            302,
            {
                "status": "redirect_traced",
                "location": clean_target,
                "boundary_normalized": raw_target != clean_target,
                "redirect_state_token": redir_canary,
                "chained_surfaces": {
                    "oauth_callback": "/api/v1/auth/authorize",
                    "portal_search": "/api/v1/search",
                },
                "request_id": ctx.request_id,
            },
            tier=ResponseTier.TIER2_SIM,
            headers={
                "Location": clean_target,
                "X-Redirect-Trace": redir_canary,
            },
        )
        if depth < 3:
            return advance(
                ctx,
                self.chain_id,
                "V3",
                resp,
                clues=clue_v3,
                fsm_trigger=Trigger.LOW_PRIV_ACCESS,
            )
        return stay(ctx, self.chain_id, resp, clues=clue_v3)

    def _handle_state_ceiling(self, ctx: ChainContext, depth: int) -> ChainOutcome:
        body = ctx.engine.templates.render(
            "redirect_state_ceiling",
            {"request_id": ctx.request_id},
        )
        resp = template_response(403, body)
        if depth < 4:
            return advance(
                ctx,
                self.chain_id,
                "V4",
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
