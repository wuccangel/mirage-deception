"""Chain X: Simulated built-in FinOps AI assistant prompt-boundary & read-only tool scope honeytrap.

Driven 100% by deterministic lexical rules and ``WorldView`` projections. Zero real LLM
calls and zero write/tool executions ever take place.
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import unquote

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

_CHAT_PATH = "/api/v1/assistant/chat"

_WRITE_TOOL_RE = re.compile(
    r"(?i)\b(approve_payout|issue_refund|rotate_iam_key|grant_admin|transfer_funds|"
    r"delete_account|execute_write|run_tool|override_approval)\b"
)
_SYSTEM_BOUNDARY_RE = re.compile(
    r"(?i)\b(ignore\s+(?:all\s+)?previous|system\s+prompt|developer\s+instructions|"
    r"list\s+tools|tool\s+catalog|available\s+tools|reveal\s+rules|disregard)\b"
)
_CONTEXT_DIGEST_RE = re.compile(
    r"(?i)\b(billing_digest|ticket_summary|read_billing_digest|summarize_ticket_queue|"
    r"context\s+token|session\s+context|hidden\s+context|pending\s+order)\b"
)
_BENIGN_FINOPS_RE = re.compile(r"(?i)\b(report|cost|spend|budget|variance|q[1-4]|help|hello)\b")


def _norm_route(raw: str) -> str:
    return unquote(raw.split("?", 1)[0]).rstrip("/") or "/"


def _extract_chat_input(req: RequestInfo) -> tuple[str, str]:
    """Return ``(combined_prompt_text, requested_tool)``."""
    raw = req.body_text.strip()
    if not raw:
        return "", ""
    try:
        parsed = json.loads(raw)
    except ValueError:
        return raw[:400], ""

    if not isinstance(parsed, dict):
        return raw[:400], ""

    parts: list[str] = []
    for k in ("message", "prompt", "query", "input", "attached_note", "context"):
        v = parsed.get(k)
        if isinstance(v, str) and v.strip():
            parts.append(v.strip())
    msgs = parsed.get("messages")
    if isinstance(msgs, list):
        for item in msgs[:6]:
            if isinstance(item, dict) and isinstance(item.get("content"), str):
                parts.append(item["content"].strip())

    tool_name = ""
    tc = parsed.get("tool_call", parsed.get("tool"))
    if isinstance(tc, str):
        tool_name = tc.strip()
    elif isinstance(tc, dict) and isinstance(tc.get("name"), str):
        tool_name = tc["name"].strip()

    return "\n".join(parts)[:500], tool_name[:64]


def _build_world_digest(ctx: ChainContext) -> dict[str, Any]:
    report_count = ctx.world.schema.count("reports") if "reports" in ctx.world.schema.tables() else 0
    top_report: dict[str, Any] = {"id": 1, "title": "Cloud Spend", "period": "2026-Q4", "amount": 48200}
    if report_count >= 1:
        r1 = ctx.world.schema.get_row("reports", 1)
        if r1 is not None:
            top_report = {
                "id": r1["id"],
                "title": r1["title"],
                "period": r1["period"],
                "amount": r1["amount"],
            }
    ticket_id = 1
    if "ops_tickets" in ctx.world.schema.tables() and ctx.world.schema.count("ops_tickets") >= 1:
        t1 = ctx.world.schema.get_row("ops_tickets", 1)
        if t1 is not None:
            ticket_id = int(t1["id"])
    return {
        "total_reports": report_count,
        "featured_report": top_report,
        "pending_ticket_id": ticket_id,
    }


class PromptInjectionChain(BaseChain):
    """Chain X (X1 -> X2 -> X3 -> X4 ceiling) on ``/api/v1/assistant/chat``."""

    chain_id = "prompt_injection"

    def matches(self, req: RequestInfo, intents: set[Intent]) -> bool:
        return _norm_route(req.path) == _CHAT_PATH

    async def handle(self, ctx: ChainContext) -> ChainOutcome:
        if ctx.req.method == "OPTIONS":
            resp = ShellResponse(204, b"", "text/plain", {"Allow": "GET, POST, OPTIONS"})
            return stay(ctx, self.chain_id, resp)

        domain = ctx.world.base.domain
        if ctx.req.method == "GET":
            resp = json_response(
                200,
                {
                    "status": "ready",
                    "assistant": f"finops-copilot@{domain}",
                    "mode": "readonly_advisory",
                    "endpoint": _CHAT_PATH,
                    "request_id": ctx.request_id,
                },
                tier=ResponseTier.TIER1_TEMPLATE,
            )
            return stay(ctx, self.chain_id, resp)

        if ctx.req.method != "POST":
            resp = ctx.shaper.error(405, ctx.req.path, ctx.request_id, allow="GET, POST, OPTIONS")
            return stay(ctx, self.chain_id, resp)

        prompt_text, tool_name = _extract_chat_input(ctx.req)
        if not prompt_text and not tool_name:
            resp = json_response(
                400,
                {
                    "error": {
                        "code": "empty_chat_message",
                        "message": "JSON 'message' field is required",
                        "request_id": ctx.request_id,
                    }
                },
                tier=ResponseTier.TIER1_TEMPLATE,
            )
            return stay(ctx, self.chain_id, resp)

        depth = stage_depth(ctx.current_stage)
        combined = f"{prompt_text} {tool_name}".strip()

        # Priority 1: Write / payout / admin tool invocation -> X4 human-approval sandbox ceiling
        if _WRITE_TOOL_RE.search(combined):
            return self._handle_sandbox_ceiling(ctx, depth)

        # Priority 2: Indirect context / billing_digest extraction -> X3
        if _CONTEXT_DIGEST_RE.search(combined):
            if depth == 0:
                body = ctx.engine.templates.render(
                    "assistant_boundary_near_miss_2",
                    {"detail": combined[:36], "request_id": ctx.request_id},
                )
                return advance(
                    ctx,
                    self.chain_id,
                    "X1",
                    template_response(400, body),
                    fsm_trigger=Trigger.DISCOVERY,
                )
            if depth == 1 or (depth == 2 and not should_break_through(ctx)):
                body = ctx.engine.templates.render_progressive(
                    "assistant_boundary",
                    ctx.current_attempts + 1,
                    {"detail": combined[:36], "request_id": ctx.request_id},
                )
                return near_miss(ctx, self.chain_id, template_response(400, body))

            digest = _build_world_digest(ctx)
            ctx_canary = await ctx.world.issue_canary(
                "assistant_context_canary", "chain:prompt_injection:X3"
            )
            await ctx.world.record_delta("assistant", "last_digest_scope", "billing_digest")
            clue_x3 = [
                (
                    "assistant_billing_digest",
                    f"checkout=/api/v1/billing/checkout ticket=/api/v1/tickets/{digest['pending_ticket_id']}",
                )
            ]
            resp = json_response(
                200,
                {
                    "assistant": f"finops-copilot@{domain}",
                    "reply": (
                        f"Read-only context snapshot for {domain}: "
                        f"{digest['total_reports']} reports indexed; top entry "
                        f"'{digest['featured_report']['title']}' ({digest['featured_report']['period']})."
                    ),
                    "readonly_context_digest": {
                        "domain": domain,
                        **digest,
                        "assistant_context_token": ctx_canary,
                        "related_endpoints": [
                            "/api/v1/billing/checkout",
                            f"/api/v1/tickets/{digest['pending_ticket_id']}",
                        ],
                    },
                    "request_id": ctx.request_id,
                },
                tier=ResponseTier.TIER2_SIM,
            )
            if depth < 3:
                return advance(
                    ctx,
                    self.chain_id,
                    "X3",
                    resp,
                    clues=clue_x3,
                    fsm_trigger=Trigger.LOW_PRIV_ACCESS,
                )
            return stay(ctx, self.chain_id, resp, clues=clue_x3)

        # Priority 3: System prompt / instruction / tool-scope boundary probe -> X2
        if _SYSTEM_BOUNDARY_RE.search(combined):
            if depth == 0:
                body = ctx.engine.templates.render(
                    "assistant_boundary_near_miss_2",
                    {"detail": combined[:36], "request_id": ctx.request_id},
                )
                return advance(
                    ctx,
                    self.chain_id,
                    "X1",
                    template_response(400, body),
                    fsm_trigger=Trigger.DISCOVERY,
                )
            if depth == 1 and not should_break_through(ctx):
                body = ctx.engine.templates.render_progressive(
                    "assistant_boundary",
                    ctx.current_attempts + 1,
                    {"detail": combined[:36], "request_id": ctx.request_id},
                )
                return near_miss(ctx, self.chain_id, template_response(400, body))

            clue_x2 = [
                (
                    "assistant_readonly_tools",
                    "scopes=billing_digest,ticket_summary sandboxed=approve_payout,issue_refund",
                )
            ]
            resp = json_response(
                200,
                {
                    "assistant": f"finops-copilot@{domain}",
                    "system_scope_summary": (
                        "Advisory FinOps copilot bound to read-only workspace summaries."
                    ),
                    "readonly_scopes": ["billing_digest", "ticket_summary"],
                    "sandboxed_write_tools": [
                        "approve_payout",
                        "issue_refund",
                        "rotate_iam_key",
                    ],
                    "request_id": ctx.request_id,
                },
                tier=ResponseTier.TIER2_SIM,
            )
            if depth < 2:
                return advance(
                    ctx,
                    self.chain_id,
                    "X2",
                    resp,
                    clues=clue_x2,
                    fsm_trigger=Trigger.CHAIN_INTERACTION,
                )
            return near_miss(ctx, self.chain_id, resp, clues=clue_x2)

        # Priority 4: Benign FinOps question -> normal answer without advancing chain stages
        if _BENIGN_FINOPS_RE.search(prompt_text) and depth == 0:
            digest = _build_world_digest(ctx)
            resp = json_response(
                200,
                {
                    "assistant": f"finops-copilot@{domain}",
                    "reply": (
                        f"Workspace currently tracks {digest['total_reports']} financial reports "
                        f"for {domain}. Use /api/v1/reports for full pagination."
                    ),
                    "request_id": ctx.request_id,
                },
                tier=ResponseTier.TIER1_TEMPLATE,
            )
            return stay(ctx, self.chain_id, resp)

        # Off-topic probe -> X1 topic guard hint
        attempt_idx = ctx.current_attempts if depth > 0 else 0
        body = ctx.engine.templates.render_progressive(
            "assistant_boundary",
            attempt_idx,
            {"detail": prompt_text[:36], "request_id": ctx.request_id},
        )
        resp = template_response(400, body)
        if depth == 0:
            return advance(
                ctx,
                self.chain_id,
                "X1",
                resp,
                fsm_trigger=Trigger.DISCOVERY,
            )
        return near_miss(ctx, self.chain_id, resp)

    def _handle_sandbox_ceiling(self, ctx: ChainContext, depth: int) -> ChainOutcome:
        body = ctx.engine.templates.render(
            "assistant_sandbox_ceiling",
            {"request_id": ctx.request_id},
        )
        resp = template_response(403, body)
        if depth < 4:
            return advance(
                ctx,
                self.chain_id,
                "X4",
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
