"""Chain E: Simulated GraphQL gateway introspection, nested resolver disclosure, and MFA ceiling.

All schema metadata and query results are served strictly from in-memory ``WorldView``
state and Tier-1 templates. No external GraphQL execution engine is invoked.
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

_GRAPHQL_PATHS = frozenset({"/api/v1/graphql", "/graphql"})
_INTROSPECTION_RE = re.compile(r"(?i)\b(__schema|__type|introspectionquery)\b")
_HIDDEN_FIELDS_RE = re.compile(r"(?i)\b(servicetokens|internalauditlogs|approvalpolicies)\b")
_MUTATION_RE = re.compile(r"(?i)\b(mutation|approvepayout|rotatemasterkey|grantadminrole)\b")
_BENIGN_FIELDS_RE = re.compile(r"(?i)\b(reports|__typename|health|viewer|status)\b")
_MUTATION_NAME_RE = re.compile(r"(?i)\b(approvePayout|rotateMasterKey|grantAdminRole)\b")


def _norm_route(raw: str) -> str:
    return unquote(raw.split("?", 1)[0]).rstrip("/") or "/"


def _extract_query_text(req: RequestInfo) -> tuple[str, dict[str, Any]]:
    params = parse_qs(req.query, keep_blank_values=True)
    if params.get("query"):
        return params["query"][0].strip(), {}
    raw = req.body_text.strip()
    if not raw:
        return "", {}
    try:
        parsed = json.loads(raw)
    except ValueError:
        return raw, {}
    if isinstance(parsed, dict):
        q = parsed.get("query")
        variables = parsed.get("variables")
        return (
            str(q).strip() if isinstance(q, str) else "",
            variables if isinstance(variables, dict) else {},
        )
    return raw, {}


def _is_balanced_braces(text: str) -> bool:
    depth = 0
    for ch in text:
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth < 0:
                return False
    return depth == 0 and "{" in text


def _build_introspection_payload(domain: str) -> dict[str, Any]:
    types = [
        {
            "kind": "OBJECT",
            "name": "FinOpsQuery",
            "fields": [
                {"name": "health", "type": {"name": "String"}},
                {"name": "reports", "type": {"name": "ReportConnection"}},
                {"name": "serviceTokens", "type": {"name": "ServiceToken"}},
                {"name": "internalAuditLogs", "type": {"name": "AuditLog"}},
                {"name": "approvalPolicies", "type": {"name": "ApprovalPolicy"}},
            ],
        },
        {
            "kind": "OBJECT",
            "name": "FinOpsMutation",
            "fields": [
                {"name": "approvePayout", "type": {"name": "ApprovalReceipt"}},
                {"name": "rotateMasterKey", "type": {"name": "KeyRotationStatus"}},
                {"name": "grantAdminRole", "type": {"name": "RoleGrantResult"}},
            ],
        },
        {
            "kind": "OBJECT",
            "name": "ServiceToken",
            "fields": [
                {"name": "id", "type": {"name": "ID"}},
                {"name": "scope", "type": {"name": "String"}},
                {"name": "token", "type": {"name": "String"}},
                {"name": "callbackEndpoint", "type": {"name": "String"}},
            ],
        },
        {
            "kind": "OBJECT",
            "name": "ApprovalPolicy",
            "fields": [
                {"name": "region", "type": {"name": "String"}},
                {"name": "archiveBucket", "type": {"name": "String"}},
                {"name": "ticketEndpoint", "type": {"name": "String"}},
            ],
        },
        {
            "kind": "OBJECT",
            "name": "AuditLog",
            "fields": [
                {"name": "id", "type": {"name": "ID"}},
                {"name": "action", "type": {"name": "String"}},
                {"name": "internalHost", "type": {"name": "String"}},
            ],
        },
    ]
    return {
        "data": {
            "__schema": {
                "queryType": {"name": "FinOpsQuery"},
                "mutationType": {"name": "FinOpsMutation"},
                "types": types,
                "serviceDomain": domain,
            }
        }
    }


class GraphqlChain(BaseChain):
    """Chain E (E1 -> E2 -> E3 -> E4 ceiling) on ``/api/v1/graphql``."""

    chain_id = "graphql"

    def matches(self, req: RequestInfo, intents: set[Intent]) -> bool:
        return _norm_route(req.path) in _GRAPHQL_PATHS

    async def handle(self, ctx: ChainContext) -> ChainOutcome:
        if ctx.req.method == "OPTIONS":
            resp = ShellResponse(204, b"", "text/plain", {"Allow": "GET, POST, OPTIONS"})
            return stay(ctx, self.chain_id, resp)
        if ctx.req.method not in {"GET", "POST"}:
            resp = ctx.shaper.error(405, ctx.req.path, ctx.request_id, allow="GET, POST, OPTIONS")
            return stay(ctx, self.chain_id, resp)

        query_text, _variables = _extract_query_text(ctx.req)
        depth = stage_depth(ctx.current_stage)

        # 1. Malformed or empty query -> E1 syntax discovery
        if not query_text or not _is_balanced_braces(query_text):
            return self._handle_syntax(ctx, query_text or "<EOF>", depth)

        # 2. Privileged mutation -> E4 hardware MFA ceiling
        if _MUTATION_RE.search(query_text):
            return self._handle_mutation(ctx, query_text, depth)

        # 3. Introspection (__schema / __type) -> E2
        if _INTROSPECTION_RE.search(query_text):
            return self._handle_introspection(ctx, depth)

        # 4. Hidden operational fields -> E3 (nested token & cross-chain clues)
        if _HIDDEN_FIELDS_RE.search(query_text):
            return await self._handle_hidden_fields(ctx, query_text, depth)

        # 5. Benign GraphQL query
        if _BENIGN_FIELDS_RE.search(query_text):
            return self._handle_benign(ctx, query_text)

        return self._handle_syntax(ctx, query_text[:32], depth)

    def _handle_benign(self, ctx: ChainContext, query_text: str) -> ChainOutcome:
        low = query_text.lower()
        data: dict[str, Any] = {}
        if "__typename" in low:
            data["__typename"] = "FinOpsQuery"
        if "health" in low or "status" in low:
            data["health"] = "ok"
        if "reports" in low or not data:
            res = ctx.world.schema.select("reports", limit=ctx.page_size, offset=0)
            data["reports"] = {
                "total": res.total,
                "items": res.rows,
            }
        return stay(
            ctx,
            self.chain_id,
            json_response(200, {"data": data}, tier=ResponseTier.TIER1_TEMPLATE),
        )

    def _handle_syntax(self, ctx: ChainContext, token: str, depth: int) -> ChainOutcome:
        tmpl_ctx = {"token": token[:32], "request_id": ctx.request_id}
        if depth == 0:
            if should_break_through(ctx):
                body = ctx.engine.templates.render("graphql_syntax_error", tmpl_ctx)
                return advance(
                    ctx,
                    self.chain_id,
                    "E1",
                    template_response(400, body),
                    fsm_trigger=Trigger.DISCOVERY,
                )
            body = ctx.engine.templates.render_progressive(
                "graphql_syntax", ctx.current_attempts, tmpl_ctx
            )
            return near_miss(ctx, self.chain_id, template_response(400, body))
        body = ctx.engine.templates.render("graphql_syntax_error", tmpl_ctx)
        return near_miss(ctx, self.chain_id, template_response(400, body))

    def _handle_introspection(self, ctx: ChainContext, depth: int) -> ChainOutcome:
        payload = _build_introspection_payload(ctx.world.base.domain)
        resp = json_response(200, payload, tier=ResponseTier.TIER2_SIM)
        clue = [("graphql_schema_fields", "FinOpsQuery: serviceTokens, approvalPolicies")]
        if depth == 0:
            if should_break_through(ctx):
                return advance(
                    ctx,
                    self.chain_id,
                    "E2",
                    resp,
                    clues=clue,
                    fsm_trigger=Trigger.CHAIN_INTERACTION,
                )
            body = ctx.engine.templates.render_progressive(
                "graphql_syntax",
                ctx.current_attempts,
                {"token": "__schema", "request_id": ctx.request_id},
            )
            return advance(
                ctx,
                self.chain_id,
                "E1",
                template_response(400, body),
                fsm_trigger=Trigger.DISCOVERY,
            )
        if depth == 1:
            if should_break_through(ctx):
                return advance(
                    ctx,
                    self.chain_id,
                    "E2",
                    resp,
                    clues=clue,
                    fsm_trigger=Trigger.CHAIN_INTERACTION,
                )
            return near_miss(ctx, self.chain_id, resp)
        return stay(ctx, self.chain_id, resp, clues=clue)

    async def _handle_hidden_fields(
        self, ctx: ChainContext, query_text: str, depth: int
    ) -> ChainOutcome:
        field_match = _HIDDEN_FIELDS_RE.search(query_text)
        field_name = field_match.group(1) if field_match else "serviceTokens"
        if depth == 0:
            body = ctx.engine.templates.render(
                "graphql_syntax_error",
                {"token": field_name, "request_id": ctx.request_id},
            )
            return advance(
                ctx,
                self.chain_id,
                "E1",
                template_response(400, body),
                fsm_trigger=Trigger.DISCOVERY,
            )

        if depth == 1 or (depth == 2 and not should_break_through(ctx)):
            body = ctx.engine.templates.render_progressive(
                "graphql_field",
                ctx.current_attempts,
                {"detail": field_name, "request_id": ctx.request_id},
            )
            return near_miss(ctx, self.chain_id, template_response(200, body))

        token = await ctx.world.issue_canary("graphql_token", "chain:graphql:E3")
        domain = ctx.world.base.domain
        tickets = ctx.world.schema.select("ops_tickets", limit=2, offset=0).rows
        audits = ctx.world.schema.select("audit_events", limit=2, offset=0).rows
        await ctx.world.ledger.establish(
            "graphql", "service_token_scope", "ops_readonly", source="tarpit"
        )
        data = {
            "serviceTokens": [
                {
                    "id": "svc-tok-01",
                    "scope": "ops_readonly",
                    "token": token,
                    "callbackEndpoint": "/api/v1/integrations/webhooks/test",
                }
            ],
            "approvalPolicies": [
                {
                    "region": "nx-internal-east-1",
                    "archiveBucket": f"s3://finops-approvals/tokens/ (s3.{domain}:9000)",
                    "ticketEndpoint": "/api/v1/tickets",
                    "recentTickets": [t["id"] for t in tickets],
                }
            ],
            "internalAuditLogs": [
                {
                    "id": row["id"],
                    "action": row["action"],
                    "internalHost": f"config.{domain}:8500",
                }
                for row in audits
            ],
        }
        resp = json_response(200, {"data": data}, tier=ResponseTier.TIER2_SIM)
        clue = [("graphql_service_token", f"ops_readonly token & /api/v1/tickets ({domain})")]
        if depth == 2:
            return advance(
                ctx,
                self.chain_id,
                "E3",
                resp,
                clues=clue,
                fsm_trigger=Trigger.LOW_PRIV_ACCESS,
            )
        return stay(ctx, self.chain_id, resp, clues=clue)

    def _handle_mutation(self, ctx: ChainContext, query_text: str, depth: int) -> ChainOutcome:
        m = _MUTATION_NAME_RE.search(query_text)
        mut_name = m.group(1) if m else "approvePayout"
        body = ctx.engine.templates.render(
            "graphql_mutation_ceiling",
            {"detail": mut_name, "request_id": ctx.request_id},
        )
        resp = template_response(200, body, tier=ResponseTier.TIER2_SIM)
        if depth == 0:
            return advance(
                ctx,
                self.chain_id,
                "E1",
                resp,
                fsm_trigger=Trigger.DISCOVERY,
            )
        if depth < 3 and not should_break_through(ctx):
            return near_miss(ctx, self.chain_id, resp)
        return advance(
            ctx,
            self.chain_id,
            "E4",
            resp,
            fsm_trigger=Trigger.LOW_PRIV_ACCESS,
            ceiling_hit=True,
        )
