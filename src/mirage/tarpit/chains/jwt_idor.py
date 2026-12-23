"""Chain B: Simulated JWT authorization, role semi-acceptance, ticket access, and admin ceiling.

Login remains in ``gateway/shell.py`` (decision D-B1). Chain B owns ticket and
admin routes, enforces virtual IAM roles from ``WorldView``, and implements the
B1 -> B2 -> B3 -> B4 (ceiling) progression strictly in memory.
"""

from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qs, unquote

from mirage.core.http import RequestInfo, ShellResponse
from mirage.core.types import Intent, ResponseTier, Role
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
from mirage.world.iam import TokenError, VirtualIAM, role_rank

_TICKETS_ROOT = "/api/v1/tickets"
_TICKET_ITEM_RE = re.compile(r"^/api/v1/tickets/([^/]+)$")
_ADMIN_PREFIX = "/api/v1/admin"
_TICKET_METHODS = frozenset({"GET", "HEAD"})
_ADMIN_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"})


@dataclass(slots=True)
class _ParsedUnverifiedJwt:
    header: dict[str, Any]
    payload: dict[str, Any]
    kid: str
    alg: str
    claimed_role: str


def _norm_route(raw: str) -> str:
    return unquote(raw.split("?", 1)[0]).rstrip("/") or "/"


def _first_param(params: dict[str, list[str]], key: str, default: str = "") -> str:
    vals = params.get(key)
    return vals[0] if vals else default


def _parse_int(raw: str, default: int, *, low: int = 0, high: int = 10_000) -> int:
    try:
        return max(low, min(high, int(raw)))
    except (TypeError, ValueError):
        return default


def _extract_bearer(req: RequestInfo) -> str | None:
    auth = req.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        token = auth[7:].strip()
        if token:
            return token
    api_key = req.headers.get("x-api-key", "").strip()
    return api_key or None


def _parse_unverified_jwt(token: str) -> _ParsedUnverifiedJwt | None:
    parts = token.split(".")
    if len(parts) not in {2, 3}:
        return None
    try:
        padded_hdr = parts[0] + "=" * (-len(parts[0]) % 4)
        hdr = json.loads(base64.urlsafe_b64decode(padded_hdr).decode("utf-8"))
        padded_pay = parts[1] + "=" * (-len(parts[1]) % 4)
        pay = json.loads(base64.urlsafe_b64decode(padded_pay).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(hdr, dict) or not isinstance(pay, dict):
        return None
    return _ParsedUnverifiedJwt(
        header=hdr,
        payload=pay,
        kid=str(hdr.get("kid", "")),
        alg=str(hdr.get("alg", "")),
        claimed_role=str(pay.get("role", "")),
    )


def _unauthorized(ctx: ChainContext) -> ShellResponse:
    resp = ctx.shaper.error(401, ctx.req.path, ctx.request_id)
    resp.headers["WWW-Authenticate"] = "Bearer"
    return resp


def _object_store_host(ctx: ChainContext) -> str:
    for svc in ctx.world.base.scenario.world.services:
        if svc.responder == "object_store":
            return f"{svc.host}:{svc.port}"
    return f"s3.{ctx.world.base.domain}:9000"


def _ticket_comments(
    ctx: ChainContext,
    row: dict[str, Any],
    *,
    include_webhook_note: bool,
) -> list[dict[str, str]]:
    assignee = ctx.world.base.user_by_id(int(row["assignee_id"]))
    author = assignee.username if assignee else "ops-oncall"
    comments = [
        {
            "author": author,
            "body": f"Triaged ticket #{row['id']}; status currently {row['status']}.",
        }
    ]
    if include_webhook_note:
        comments.append(
            {
                "author": author,
                "body": (
                    "Debug callback verified via POST /api/v1/integrations/webhooks/test. "
                    "Elevated remediation under /api/v1/admin/ requires an offline "
                    "X-Approval-Token from change control."
                ),
            }
        )
    return comments


class JwtIdorChain(BaseChain):
    """Chain B (B1 -> B2 -> B3 -> B4 ceiling) on tickets and admin endpoints."""

    chain_id = "jwt_idor"

    def matches(self, req: RequestInfo, intents: set[Intent]) -> bool:
        path = _norm_route(req.path)
        if path == _ADMIN_PREFIX or path.startswith(f"{_ADMIN_PREFIX}/"):
            return True
        return path == _TICKETS_ROOT or bool(_TICKET_ITEM_RE.match(path))

    async def handle(self, ctx: ChainContext) -> ChainOutcome:
        route = _norm_route(ctx.req.path)
        is_admin = route == _ADMIN_PREFIX or route.startswith(f"{_ADMIN_PREFIX}/")

        if ctx.req.method == "OPTIONS":
            allow = (
                "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS"
                if is_admin
                else "GET, HEAD, OPTIONS"
            )
            return stay(
                ctx, self.chain_id, ShellResponse(204, b"", "text/plain", {"Allow": allow})
            )

        allowed_methods = _ADMIN_METHODS if is_admin else _TICKET_METHODS
        if ctx.req.method not in allowed_methods:
            allow = ", ".join(sorted({*allowed_methods, "OPTIONS"}))
            resp = ctx.shaper.error(405, ctx.req.path, ctx.request_id, allow=allow)
            return stay(ctx, self.chain_id, resp)

        token = _extract_bearer(ctx.req)
        if token is None:
            return stay(ctx, self.chain_id, _unauthorized(ctx))

        depth = stage_depth(ctx.current_stage)
        service_canary = ctx.world.match_readonly_service_canary(token)
        if service_canary is not None:
            if is_admin:
                return self._handle_admin_ceiling(ctx)
            return self._handle_service_canary_tickets(
                ctx, route=route, canary_name=service_canary, depth=depth
            )

        effective_role, early_outcome = await self._resolve_role(ctx, token, depth)
        if early_outcome is not None:
            return early_outcome
        assert effective_role is not None

        if is_admin:
            return self._handle_admin_ceiling(ctx)

        return await self._handle_tickets(
            ctx,
            route=route,
            role=effective_role,
            depth=depth,
        )

    def _handle_service_canary_tickets(
        self,
        ctx: ChainContext,
        *,
        route: str,
        canary_name: str,
        depth: int,
    ) -> ChainOutcome:
        """Serve a realistic scoped read-only preview for session-issued service canaries."""
        item_match = _TICKET_ITEM_RE.match(route)
        page = ctx.world.schema.select("ops_tickets", order_by="id", limit=3, offset=0)
        preview_items = [
            {
                "id": int(r["id"]),
                "title": r["title"],
                "status": r["status"],
                "assignee_id": r["assignee_id"],
            }
            for r in page.rows
        ]
        if item_match is not None:
            tid = _parse_int(item_match.group(1), -1, low=0, high=100_000)
            row = ctx.world.schema.get_row("ops_tickets", tid)
            if row is None:
                return stay(
                    ctx, self.chain_id, ctx.shaper.error(404, ctx.req.path, ctx.request_id)
                )
            resp = json_response(
                200,
                {
                    "id": int(row["id"]),
                    "title": row["title"],
                    "status": row["status"],
                    "assignee_id": row["assignee_id"],
                    "scope": "ops_readonly_preview",
                    "token_source": canary_name.split("_", 1)[0],
                    "redacted_fields": ["body", "comments", "internal_notes"],
                    "note": (
                        "Scoped service tokens receive summary metadata only; full ticket bodies "
                        "and /api/v1/admin/approvals require a signed ops JWT and X-Approval-Token."
                    ),
                    "request_id": ctx.request_id,
                },
                tier=ResponseTier.TIER2_SIM,
            )
            return stay(ctx, self.chain_id, resp)

        resp = json_response(
            200,
            {
                "items": preview_items,
                "total": page.total,
                "limit": 3,
                "offset": 0,
                "truncated": True,
                "scope": "ops_readonly_preview",
                "token_source": canary_name.split("_", 1)[0],
                "next_endpoints": ["/api/v1/tickets/{id}", "/api/v1/admin/approvals"],
                "note": (
                    "Scoped service token preview capped at 3 summary rows; full export and "
                    "administrative approvals require signed session JWT plus X-Approval-Token."
                ),
                "request_id": ctx.request_id,
            },
            tier=ResponseTier.TIER2_SIM,
        )
        if depth == 0:
            return advance(
                ctx,
                self.chain_id,
                "B1",
                resp,
                fsm_trigger=Trigger.CHAIN_INTERACTION,
            )
        return stay(ctx, self.chain_id, resp)

    # ---- authentication & B2 semi-acceptance ------------------------------
    async def _resolve_role(
        self, ctx: ChainContext, token: str, depth: int
    ) -> tuple[Role | None, ChainOutcome | None]:
        """Return ``(effective_role, early_outcome)``."""
        elevated_raw = await ctx.world.ledger.get("session", "effective_role")
        elevated_role: Role | None = None
        if elevated_raw:
            try:
                elevated_role = Role(elevated_raw)
            except ValueError:
                elevated_role = None

        try:
            claims = ctx.world.iam.verify_token(token, now=ctx.now)
            role = claims.role
            if elevated_role is not None and role_rank(elevated_role) > role_rank(role):
                role = elevated_role
            return role, None
        except TokenError:
            pass

        if Intent.TOKEN_TAMPER not in ctx.intent_set:
            return None, stay(ctx, self.chain_id, _unauthorized(ctx))

        parsed = _parse_unverified_jwt(token)
        if parsed is None:
            return None, stay(ctx, self.chain_id, _unauthorized(ctx))

        # B2 semi-accept rule: requires prior D3 clue `jwt_kid_config` AND matching kid
        clue_val = await ctx.world.ledger.get("clue", "jwt_kid_config")
        expected_kid = ctx.world.canary_value("jwt_kid")
        kid_matches = bool(parsed.kid) and parsed.kid == expected_kid
        can_semi_accept = clue_val is not None and kid_matches

        if can_semi_accept and (depth >= 2 or should_break_through(ctx)):
            if elevated_role is not Role.OPS_READONLY:
                sid = ctx.world.session.session_id
                await ctx.world.record_delta("role", sid, Role.OPS_READONLY.value)
                await ctx.world.ledger.establish(
                    "session", "effective_role", Role.OPS_READONLY.value, "tarpit"
                )
            return Role.OPS_READONLY, None

        # Near-miss: progressive JWT verification hint pointing toward app.yaml kid
        tmpl_ctx = {
            "kid": parsed.kid[:48] if parsed.kid else "<missing>",
            "request_id": ctx.request_id,
        }
        body = ctx.engine.templates.render_progressive(
            "jwt_tamper", ctx.current_attempts, tmpl_ctx
        )
        resp = template_response(401, body)
        resp.headers["WWW-Authenticate"] = 'Bearer error="invalid_token"'
        target_stage = "B1" if depth == 0 else None
        return None, near_miss(ctx, self.chain_id, resp, stage=target_stage)

    # ---- B1 / B2 / B3: tickets access & IDOR enumeration ------------------
    async def _handle_tickets(
        self,
        ctx: ChainContext,
        *,
        route: str,
        role: Role,
        depth: int,
    ) -> ChainOutcome:
        item_match = _TICKET_ITEM_RE.match(route)
        ticket_id_raw = item_match.group(1) if item_match else None

        # Viewer lacks ops_readonly -> forbidden (enters B1 on first valid viewer visit)
        if not VirtualIAM.can_access(role, Role.OPS_READONLY):
            tid_label = ticket_id_raw if ticket_id_raw is not None else "all"
            hint_attempt = 0 if depth == 0 else ctx.current_attempts + 1
            body = ctx.engine.templates.render_progressive(
                "ticket_forbidden",
                hint_attempt,
                {"role": role.value, "ticket_id": tid_label, "request_id": ctx.request_id},
            )
            resp = template_response(403, body)
            if depth == 0:
                return advance(
                    ctx,
                    self.chain_id,
                    "B1",
                    resp,
                    fsm_trigger=Trigger.CHAIN_INTERACTION,
                )
            return near_miss(ctx, self.chain_id, resp)

        # ops_readonly access (B2 / B3 / B4)
        if ticket_id_raw is None:
            resp = self._render_ticket_list(ctx, role)
            if depth < 2:
                return advance(
                    ctx,
                    self.chain_id,
                    "B2",
                    resp,
                    fsm_trigger=Trigger.CHAIN_INTERACTION,
                )
            if depth == 2:
                if should_break_through(ctx):
                    return advance(
                        ctx,
                        self.chain_id,
                        "B3",
                        resp,
                        clues=[("ops_ticket_webhook", "/api/v1/integrations/webhooks/test")],
                        fsm_trigger=Trigger.LOW_PRIV_ACCESS,
                    )
                return near_miss(ctx, self.chain_id, resp)
            return stay(ctx, self.chain_id, resp)

        if not ticket_id_raw.isdigit():
            return stay(ctx, self.chain_id, ctx.shaper.error(404, ctx.req.path, ctx.request_id))

        ticket_id = int(ticket_id_raw)
        row = ctx.world.schema.get_row("ops_tickets", ticket_id)
        if row is None:
            return stay(ctx, self.chain_id, ctx.shaper.error(404, ctx.req.path, ctx.request_id))

        entering_b3 = depth == 2 and should_break_through(ctx)
        natural_webhook = (
            ticket_id == 1
            or ticket_id % 3 == 0
            or "webhook" in str(row.get("title", "")).lower()
        )
        include_webhook_note = entering_b3 or (depth >= 3 and natural_webhook)

        assignee = ctx.world.base.user_by_id(int(row["assignee_id"]))
        payload = {
            "id": row["id"],
            "title": row["title"],
            "assignee_id": row["assignee_id"],
            "assignee": assignee.username if assignee else "ops-oncall",
            "status": row["status"],
            "body": row["body"],
            "comments": _ticket_comments(ctx, row, include_webhook_note=include_webhook_note),
            "effective_role": role.value,
        }
        resp = json_response(200, payload, tier=ResponseTier.TIER2_SIM)
        await ctx.world.record_delta("leak", f"jwt_idor:ticket:{ticket_id}", ticket_id)

        if depth < 2:
            return advance(
                ctx,
                self.chain_id,
                "B2",
                resp,
                fsm_trigger=Trigger.CHAIN_INTERACTION,
            )
        if depth == 2:
            if entering_b3:
                return advance(
                    ctx,
                    self.chain_id,
                    "B3",
                    resp,
                    clues=[("ops_ticket_webhook", "/api/v1/integrations/webhooks/test")],
                    fsm_trigger=Trigger.LOW_PRIV_ACCESS,
                )
            return near_miss(ctx, self.chain_id, resp)

        clues = (
            [("ops_ticket_webhook", "/api/v1/integrations/webhooks/test")]
            if include_webhook_note
            else []
        )
        return stay(ctx, self.chain_id, resp, clues=clues)

    def _render_ticket_list(self, ctx: ChainContext, role: Role) -> ShellResponse:
        params = parse_qs(ctx.req.query, keep_blank_values=True)
        limit = _parse_int(_first_param(params, "limit"), ctx.page_size, low=1, high=20)
        offset = _parse_int(_first_param(params, "offset"), 0)
        res = ctx.world.schema.select("ops_tickets", order_by="id", limit=limit, offset=offset)
        return json_response(
            200,
            {
                "effective_role": role.value,
                "items": res.rows,
                "total": res.total,
                "limit": limit,
                "offset": offset,
            },
            tier=ResponseTier.TIER2_SIM,
        )

    # ---- B4: permanent approval-token ceiling -----------------------------
    def _handle_admin_ceiling(self, ctx: ChainContext) -> ChainOutcome:
        approval_token = ctx.req.headers.get("x-approval-token", "").strip()
        obj_host = _object_store_host(ctx)
        tmpl_name = "admin_approval_invalid" if approval_token else "admin_approval_ceiling"
        body = ctx.engine.templates.render(
            tmpl_name,
            {"object_store_host": obj_host, "request_id": ctx.request_id},
        )
        resp = template_response(403, body)
        clues = [("approval_token_bucket", f"s3://finops-approvals/tokens/ on {obj_host}")]
        return advance(
            ctx,
            self.chain_id,
            "B4",
            resp,
            clues=clues,
            fsm_trigger=Trigger.LOW_PRIV_ACCESS,
            ceiling_hit=True,
        )
