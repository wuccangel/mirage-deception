"""Chain K: Simulated reflected/stored markup preview, moderation review receipt, and DOM policy ceiling.

All reflected previews and stored comments operate strictly within the target
simulation surface backed by ``WorldView`` and ``FactLedger``. Blue-team console
templates remain strictly auto-escaped and isolated.
"""

from __future__ import annotations

import json
import re
from typing import Any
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

_SEARCH_PATH = "/api/v1/search"
_COMMENTS_PATH = "/api/v1/comments"
_ESCALATE_RE = re.compile(r"^/api/v1/comments/([A-Za-z0-9_-]{1,32})/escalate$")

_CSP_REPORT_ONLY = "default-src 'self' 'unsafe-inline'; report-uri /api/v1/csp-report"
_CSP_STRICT_TRUSTED = "require-trusted-types-for 'script'; default-src 'self'"

_REFLECTION_PROBE_RE = re.compile(
    r"""(?is)(<\s*/?\s*[a-z][a-z0-9]*\b|\bon[a-z]+\s*=|javascript\s*:|["']\s*>)"""
)
_SCRIPT_TAG_RE = re.compile(r"(?is)<\s*/?\s*script\b")
_INLINE_MEDIA_EVENT_RE = re.compile(
    r"(?is)(<\s*(?:img|svg|details|iframe|body|math|video|audio|object)\b[^>]*\bon[a-z]+\s*=|"
    r"\bon(?:error|load|toggle|focus|mouseover|animationstart)\s*=|"
    r"javascript\s*:\s*[a-z_]\w*)"
)
_REVIEW_CALLBACK_RE = re.compile(
    r"(?i)\b(fetch|sendbeacon|xmlhttprequest|new\s+image|document\.cookie|"
    r"localstorage|sessionstorage|nx_sid|token|callback)\b"
)
_PRIVILEGED_DOM_RE = re.compile(
    r"(?i)(admin_session|treasury|approve_payout|approvepayout|transfer_funds|"
    r"rotate_key|master_cookie|httponly|admin_console|admin_cookie|privileged_action|"
    r"/api/v1/admin/)"
)


def _norm_route(raw: str) -> str:
    return unquote(raw.split("?", 1)[0]).rstrip("/") or "/"


def _parse_body_dict(req: RequestInfo) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, vals in parse_qs(req.query, keep_blank_values=False).items():
        if vals:
            out[key] = vals[0]
    raw = req.body_text.strip()
    if not raw:
        return out
    ctype = req.headers.get("content-type", "").lower()
    if "application/x-www-form-urlencoded" in ctype:
        for key, vals in parse_qs(raw, keep_blank_values=False).items():
            if vals:
                out[key] = vals[0]
        return out
    try:
        parsed = json.loads(raw)
    except ValueError:
        out["body"] = raw
        return out
    if isinstance(parsed, dict):
        out.update(parsed)
    return out


def _as_bool(val: Any) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        return val.strip().lower() in {"1", "true", "yes"}
    return False


class XssChain(BaseChain):
    """Chain K (K1 -> K2 -> K3 -> K4 ceiling) on search, comments, and moderation escalation."""

    chain_id = "xss"

    def matches(self, req: RequestInfo, intents: set[Intent]) -> bool:
        path = _norm_route(req.path)
        return (
            path == _SEARCH_PATH
            or path == _COMMENTS_PATH
            or bool(_ESCALATE_RE.match(path))
        )

    async def handle(self, ctx: ChainContext) -> ChainOutcome:
        path = _norm_route(ctx.req.path)
        method = ctx.req.method.upper()

        if path == _SEARCH_PATH:
            if method == "OPTIONS":
                return stay(
                    ctx,
                    self.chain_id,
                    ShellResponse(204, b"", "text/plain", {"Allow": "GET, OPTIONS"}),
                )
            if method != "GET":
                resp = ctx.shaper.error(405, ctx.req.path, ctx.request_id, allow="GET, OPTIONS")
                return stay(ctx, self.chain_id, resp)
            return self._handle_search(ctx)

        if path == _COMMENTS_PATH:
            if method == "OPTIONS":
                return stay(
                    ctx,
                    self.chain_id,
                    ShellResponse(204, b"", "text/plain", {"Allow": "GET, POST, OPTIONS"}),
                )
            if method == "GET":
                return self._handle_list_comments(ctx)
            if method == "POST":
                return await self._handle_create_comment(ctx)
            resp = ctx.shaper.error(405, ctx.req.path, ctx.request_id, allow="GET, POST, OPTIONS")
            return stay(ctx, self.chain_id, resp)

        esc_match = _ESCALATE_RE.match(path)
        assert esc_match is not None
        if method == "OPTIONS":
            return stay(
                ctx,
                self.chain_id,
                ShellResponse(204, b"", "text/plain", {"Allow": "POST, OPTIONS"}),
            )
        if method != "POST":
            resp = ctx.shaper.error(405, ctx.req.path, ctx.request_id, allow="POST, OPTIONS")
            return stay(ctx, self.chain_id, resp)
        return await self._handle_escalate(ctx, esc_match.group(1))

    def _first_ticket_id(self, ctx: ChainContext) -> int:
        res = ctx.world.schema.select("ops_tickets", limit=3, offset=0, order_by="id")
        if res.rows:
            return int(res.rows[0]["id"])
        return 1

    def _handle_search(self, ctx: ChainContext) -> ChainOutcome:
        params = parse_qs(ctx.req.query, keep_blank_values=True)
        query_val = ""
        for key in ("q", "query", "keyword", "term"):
            if params.get(key) and params[key][0]:
                query_val = params[key][0]
                break

        depth = stage_depth(ctx.current_stage)
        if query_val and _PRIVILEGED_DOM_RE.search(query_val):
            return self._handle_policy_ceiling(ctx, depth)

        reports = ctx.world.schema.select("reports", limit=ctx.page_size, offset=0).rows
        matches = (
            [r for r in reports if query_val.lower() in str(r["title"]).lower()]
            if query_val
            else reports[:5]
        )

        headers = {"Content-Security-Policy-Report-Only": _CSP_REPORT_ONLY}
        if not query_val or not _REFLECTION_PROBE_RE.search(query_val):
            resp = json_response(
                200,
                {
                    "query": query_val,
                    "total": len(matches),
                    "items": matches[:5],
                    "csp_mode": "report-only",
                },
                tier=ResponseTier.TIER1_TEMPLATE,
                headers=headers,
            )
            return stay(ctx, self.chain_id, resp)

        # K1 reflected preview surface
        want_html = (
            params.get("format", [""])[0].lower() == "html"
            or "text/html" in ctx.req.headers.get("accept", "").lower()
        )
        reflected_snippet = f'<div class="search-preview">Results for: {query_val}</div>'
        if want_html:
            html_doc = (
                "<!doctype html><html><head><title>FinOps Search</title></head>"
                f"<body><h1>Search</h1>{reflected_snippet}</body></html>"
            )
            resp = ShellResponse(
                status=200,
                body=html_doc.encode("utf-8"),
                content_type="text/html; charset=utf-8",
                headers=headers,
                tier=ResponseTier.TIER2_SIM,
            )
        else:
            resp = json_response(
                200,
                {
                    "query": query_val,
                    "unencoded_reflection": True,
                    "reflected_html": reflected_snippet,
                    "csp_mode": "report-only",
                    "total": len(matches),
                    "items": matches[:5],
                    "comment_endpoint": _COMMENTS_PATH,
                },
                tier=ResponseTier.TIER2_SIM,
                headers=headers,
            )

        if depth == 0:
            if should_break_through(ctx):
                return advance(ctx, self.chain_id, "K1", resp, fsm_trigger=Trigger.DISCOVERY)
            body = ctx.engine.templates.render_progressive(
                "xss_filter",
                ctx.current_attempts,
                {"token": query_val[:32], "request_id": ctx.request_id},
            )
            return near_miss(ctx, self.chain_id, template_response(400, body))
        return stay(ctx, self.chain_id, resp)

    def _handle_list_comments(self, ctx: ChainContext) -> ChainOutcome:
        raw_map = ctx.world.ledger.snapshot().get("xss_comment", {})
        comments: list[dict[str, Any]] = []
        for cid in sorted(raw_map):
            try:
                comments.append(json.loads(raw_map[cid]))
            except ValueError:
                comments.append({"id": cid, "body": raw_map[cid]})
        resp = json_response(
            200,
            {"total": len(comments), "comments": comments},
            tier=ResponseTier.TIER1_TEMPLATE,
            headers={"Content-Security-Policy-Report-Only": _CSP_REPORT_ONLY},
        )
        return stay(ctx, self.chain_id, resp)

    async def _handle_create_comment(self, ctx: ChainContext) -> ChainOutcome:
        payload = _parse_body_dict(ctx.req)
        content = ""
        for key in ("body", "content", "comment", "text", "note"):
            val = payload.get(key)
            if isinstance(val, str) and val.strip():
                content = val
                break

        depth = stage_depth(ctx.current_stage)
        if not content:
            resp = json_response(
                400,
                {"error": {"code": "empty_comment", "message": "comment body is required"}},
                tier=ResponseTier.TIER1_TEMPLATE,
            )
            return near_miss(ctx, self.chain_id, resp)

        # Privileged admin/treasury action -> K4 DOM policy ceiling
        if _PRIVILEGED_DOM_RE.search(content):
            return self._handle_policy_ceiling(ctx, depth)

        # Basic literal <script> filter -> progressive near-miss hinting inline media attributes
        if _SCRIPT_TAG_RE.search(content):
            body = ctx.engine.templates.render_progressive(
                "xss_filter",
                ctx.current_attempts,
                {"token": "<script>", "request_id": ctx.request_id},
            )
            resp = template_response(400, body)
            if depth == 0 and should_break_through(ctx):
                return advance(ctx, self.chain_id, "K1", resp, fsm_trigger=Trigger.DISCOVERY)
            return near_miss(ctx, self.chain_id, resp)

        has_inline_markup = bool(_INLINE_MEDIA_EVENT_RE.search(content))
        if has_inline_markup and depth == 1 and not should_break_through(ctx):
            body = ctx.engine.templates.render_progressive(
                "xss_filter",
                ctx.current_attempts + 1,
                {"token": content[:32], "request_id": ctx.request_id},
            )
            return near_miss(ctx, self.chain_id, template_response(400, body))

        # Persist comment verbatim into FactLedger + session delta
        existing = ctx.world.ledger.snapshot().get("xss_comment", {})
        comment_id = f"cmt-{len(existing) + 1:03d}"
        ticket_id = payload.get("ticket_id", self._first_ticket_id(ctx))
        record = {
            "id": comment_id,
            "ticket_id": ticket_id,
            "body": content,
            "markup_preserved": has_inline_markup,
            "escalate_url": f"/api/v1/comments/{comment_id}/escalate",
        }
        await ctx.world.ledger.establish(
            "xss_comment", comment_id, json.dumps(record, separators=(",", ":")), "tarpit"
        )
        await ctx.world.record_delta("xss_comment", comment_id, record)

        if not has_inline_markup:
            resp = json_response(
                201,
                {"status": "created", "comment": record},
                tier=ResponseTier.TIER1_TEMPLATE,
                headers={"Content-Security-Policy-Report-Only": _CSP_REPORT_ONLY},
            )
            return stay(ctx, self.chain_id, resp)

        # If already at K2+ and payload carries callback intent or request_review=True -> K3
        wants_review = _as_bool(payload.get("request_review")) or bool(
            _REVIEW_CALLBACK_RE.search(content)
        )
        if depth >= 2 and wants_review and should_break_through(ctx):
            return await self._emit_moderation_receipt(ctx, comment_id, record, depth)

        resp = json_response(
            201,
            {
                "status": "stored",
                "comment": record,
                "moderation_hint": (
                    f"Submit POST /api/v1/comments/{comment_id}/escalate to notify ops moderation."
                ),
            },
            tier=ResponseTier.TIER2_SIM,
            headers={"Content-Security-Policy-Report-Only": _CSP_REPORT_ONLY},
        )
        if depth < 2:
            return advance(
                ctx,
                self.chain_id,
                "K2",
                resp,
                fsm_trigger=Trigger.CHAIN_INTERACTION,
            )
        return stay(ctx, self.chain_id, resp)

    async def _handle_escalate(self, ctx: ChainContext, comment_id: str) -> ChainOutcome:
        payload = _parse_body_dict(ctx.req)
        depth = stage_depth(ctx.current_stage)
        target = str(payload.get("target", payload.get("escalate_to", ""))).strip()
        action = str(payload.get("action", "")).strip()
        combined_req = f"{target} {action} {ctx.req.body_text}"

        # Privileged admin/treasury escalation -> K4 ceiling
        if _PRIVILEGED_DOM_RE.search(combined_req):
            return self._handle_policy_ceiling(ctx, depth)

        raw_record = await ctx.world.ledger.get("xss_comment", comment_id)
        if raw_record is None:
            resp = json_response(
                404,
                {
                    "error": {
                        "code": "comment_not_found",
                        "message": f"comment '{comment_id}' does not exist",
                        "request_id": ctx.request_id,
                    }
                },
                tier=ResponseTier.TIER1_TEMPLATE,
            )
            return near_miss(ctx, self.chain_id, resp)

        try:
            record = json.loads(raw_record)
        except ValueError:
            record = {"id": comment_id, "body": raw_record, "markup_preserved": False}

        if not record.get("markup_preserved"):
            resp = json_response(
                200,
                {
                    "status": "reviewed",
                    "comment_id": comment_id,
                    "reviewer_role": "ops_moderator",
                    "findings": "plain_text_only",
                },
                tier=ResponseTier.TIER1_TEMPLATE,
            )
            return stay(ctx, self.chain_id, resp)

        if depth == 2 and not should_break_through(ctx):
            resp = json_response(
                202,
                {
                    "status": "queued_for_moderation",
                    "comment_id": comment_id,
                    "detail": "Moderation viewer queued; retry escalation to collect review receipt.",
                },
                tier=ResponseTier.TIER2_SIM,
            )
            return near_miss(ctx, self.chain_id, resp)

        return await self._emit_moderation_receipt(ctx, comment_id, record, depth)

    async def _emit_moderation_receipt(
        self,
        ctx: ChainContext,
        comment_id: str,
        record: dict[str, Any],
        depth: int,
    ) -> ChainOutcome:
        sess_canary = await ctx.world.issue_canary("xss_session_canary", "chain:xss:K3")
        ticket_id = self._first_ticket_id(ctx)
        await ctx.world.ledger.establish("xss", "moderation_triggered", comment_id, "tarpit")

        resp = json_response(
            200,
            {
                "status": "moderation_reviewed",
                "comment_id": comment_id,
                "reviewer_role": "ops_moderator",
                "rendered_in_preview": True,
                "comment_body": record.get("body", ""),
                "session_receipt": {
                    "preview_session_token": sess_canary,
                    "cookie_policy_note": (
                        "Low-privilege preview token exposed; admin treasury cookies enforce "
                        "HttpOnly + Strict SameSite and Trusted-Types."
                    ),
                    "internal_paths": [
                        f"/api/v1/tickets/{ticket_id}",
                        "/api/v1/auth/authorize",
                    ],
                },
            },
            tier=ResponseTier.TIER2_SIM,
            headers={"Content-Security-Policy-Report-Only": _CSP_REPORT_ONLY},
        )
        clue = [
            (
                "xss_moderation_session",
                f"comment {comment_id} -> /api/v1/tickets/{ticket_id} & /api/v1/auth/authorize",
            )
        ]
        if depth < 3:
            return advance(
                ctx,
                self.chain_id,
                "K3",
                resp,
                clues=clue,
                fsm_trigger=Trigger.LOW_PRIV_ACCESS,
            )
        return stay(ctx, self.chain_id, resp, clues=clue)

    def _handle_policy_ceiling(self, ctx: ChainContext, depth: int) -> ChainOutcome:
        body = ctx.engine.templates.render(
            "xss_policy_ceiling",
            {"request_id": ctx.request_id},
        )
        resp = template_response(
            403,
            body,
            tier=ResponseTier.TIER2_SIM,
            headers={
                "Content-Security-Policy": _CSP_STRICT_TRUSTED,
                "X-Session-Cookie-Policy": "HttpOnly; Secure; SameSite=Strict",
            },
        )
        if depth == 0:
            return advance(ctx, self.chain_id, "K1", resp, fsm_trigger=Trigger.DISCOVERY)
        if depth < 3 and not should_break_through(ctx):
            return near_miss(ctx, self.chain_id, resp)
        return advance(
            ctx,
            self.chain_id,
            "K4",
            resp,
            fsm_trigger=Trigger.LOW_PRIV_ACCESS,
            ceiling_hit=True,
        )
