"""Chain J: Simulated JSON / NoSQL audit log filter, cross-tenant pagination, and cold-archive ceiling.

All filtering runs strictly in Python over the in-memory ``WorldView.schema``
``audit_events`` relation. No database engine or query interpreter is invoked.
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

_AUDIT_SEARCH_PATH = "/api/v1/audit/search"
_BRACKET_OP_RE = re.compile(r"^([A-Za-z_]\w*)\[(\$[a-z]+)\]$", re.IGNORECASE)

_COMPARISON_OPS = frozenset({"$ne", "$gt", "$gte", "$lt", "$lte", "$nin", "$in", "$exists", "$or", "$and"})
_EXTRACT_OPS = frozenset({"$regex", "$where"})
_SEALED_PARTITIONS = frozenset({"secrets_audit", "vault_audit", "worm_secrets", "cold_archive"})
_MAX_FILTER_JSON_DEPTH = 32


def _exceeds_json_depth(raw: str, max_depth: int = _MAX_FILTER_JSON_DEPTH) -> bool:
    """Fast lexical nesting depth check to prevent ``RecursionError`` on deeply nested JSON."""
    depth = 0
    in_str = False
    escaped = False
    for ch in raw:
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                return True
        elif ch in "}]":
            depth = max(0, depth - 1)
    return False


def _norm_route(raw: str) -> str:
    return unquote(raw.split("?", 1)[0]).rstrip("/") or "/"


def _parse_int(val: Any, default: int, *, low: int = 0, high: int = 10_000) -> int:
    try:
        return max(low, min(high, int(val)))
    except (TypeError, ValueError):
        return default


def _parse_search_request(req: RequestInfo) -> tuple[dict[str, Any], str, int, int]:
    """Return ``(filter_obj, partition, limit, offset)`` from query and/or JSON body."""
    filter_obj: dict[str, Any] = {}
    partition = "active_audit"
    limit = 10
    offset = 0

    for key, vals in parse_qs(req.query, keep_blank_values=False).items():
        if not vals:
            continue
        val = vals[0]
        if key == "partition":
            partition = val.strip()
        elif key == "limit":
            limit = _parse_int(val, limit, low=1, high=100)
        elif key == "offset":
            offset = _parse_int(val, offset, low=0, high=10_000)
        else:
            bm = _BRACKET_OP_RE.match(key)
            if bm:
                field, op = bm.group(1), bm.group(2).lower()
                existing = filter_obj.get(field)
                if not isinstance(existing, dict):
                    existing = {}
                    filter_obj[field] = existing
                existing[op] = val
            else:
                filter_obj[key] = val

    raw = req.body_text.strip()
    if raw:
        try:
            parsed = json.loads(raw)
        except (ValueError, RecursionError):
            parsed = None
        if isinstance(parsed, dict):
            if "partition" in parsed and isinstance(parsed["partition"], str):
                partition = parsed["partition"].strip()
            elif "collection" in parsed and isinstance(parsed["collection"], str):
                partition = parsed["collection"].strip()
            if "limit" in parsed:
                limit = _parse_int(parsed["limit"], limit, low=1, high=100)
            if "offset" in parsed:
                offset = _parse_int(parsed["offset"], offset, low=0, high=10_000)
            if isinstance(parsed.get("filter"), dict):
                filter_obj.update(parsed["filter"])
            elif isinstance(parsed.get("query"), dict):
                filter_obj.update(parsed["query"])
            else:
                for k, v in parsed.items():
                    if k not in {"partition", "collection", "limit", "offset", "sort"}:
                        filter_obj[k] = v

    return filter_obj, partition, limit, offset


def _collect_operators(
    obj: Any, *, field: str = "", depth: int = 0
) -> list[tuple[str, str, Any]]:
    """Collect ``(field, operator, value)`` triples up to bounded recursion depth."""
    if depth > 5:
        return []
    found: list[tuple[str, str, Any]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            ks = str(k)
            if ks.startswith("$"):
                found.append((field, ks.lower(), v))
                if isinstance(v, (dict, list)):
                    found.extend(_collect_operators(v, field=field, depth=depth + 1))
            elif isinstance(v, (dict, list)):
                found.extend(_collect_operators(v, field=ks, depth=depth + 1))
    elif isinstance(obj, list):
        for item in obj[:20]:
            found.extend(_collect_operators(item, field=field, depth=depth + 1))
    return found


def _references_sealed_partition(partition: str, filter_obj: dict[str, Any]) -> bool:
    if partition.strip().lower() in _SEALED_PARTITIONS:
        return True
    try:
        raw_blob = json.dumps(filter_obj, separators=(",", ":")).lower()
    except (ValueError, TypeError, RecursionError):
        return False
    return any(name in raw_blob for name in _SEALED_PARTITIONS)


def _match_field_expr(row_val: Any, expr: Any) -> bool:
    """Evaluate a restricted, safe Python predicate on a single virtual audit field."""
    if not isinstance(expr, dict):
        return str(row_val).lower() == str(expr).lower()

    row_str = str(row_val)
    for op, target in expr.items():
        op_l = str(op).lower()
        if op_l == "$ne":
            if row_str.lower() == str(target).lower():
                return False
        elif op_l == "$gt":
            if row_str <= str(target):
                return False
        elif op_l == "$gte":
            if row_str < str(target):
                return False
        elif op_l == "$lt":
            if row_str >= str(target):
                return False
        elif op_l == "$lte":
            if row_str > str(target):
                return False
        elif op_l == "$in":
            vals = target if isinstance(target, list) else [target]
            if row_str.lower() not in {str(v).lower() for v in vals}:
                return False
        elif op_l == "$nin":
            vals = target if isinstance(target, list) else [target]
            if row_str.lower() in {str(v).lower() for v in vals}:
                return False
        elif op_l == "$exists":
            want = bool(target)
            if bool(row_str) != want:
                return False
        elif op_l == "$regex":
            pat = str(target)[:64]
            try:
                if not re.search(pat, row_str, re.IGNORECASE):
                    return False
            except re.error:
                if pat.lower() not in row_str.lower():
                    return False
    return True


def _matches_filter(row: dict[str, Any], filter_obj: dict[str, Any]) -> bool:
    for key, expr in filter_obj.items():
        if key == "$or" and isinstance(expr, list):
            if not any(
                isinstance(branch, dict) and _matches_filter(row, branch) for branch in expr[:10]
            ):
                return False
        elif key == "$and" and isinstance(expr, list):
            if not all(
                isinstance(branch, dict) and _matches_filter(row, branch) for branch in expr[:10]
            ):
                return False
        elif key.startswith("$"):
            continue
        elif key in row and not _match_field_expr(row[key], expr):
            return False
    return True


class NosqlChain(BaseChain):
    """Chain J (J1 -> J2 -> J3 -> J4 ceiling) on ``/api/v1/audit/search``."""

    chain_id = "nosql"

    def matches(self, req: RequestInfo, intents: set[Intent]) -> bool:
        return _norm_route(req.path) == _AUDIT_SEARCH_PATH

    async def handle(self, ctx: ChainContext) -> ChainOutcome:
        method = ctx.req.method.upper()
        if method == "OPTIONS":
            return stay(
                ctx,
                self.chain_id,
                ShellResponse(204, b"", "text/plain", {"Allow": "GET, POST, OPTIONS"}),
            )
        if method not in {"GET", "POST"}:
            resp = ctx.shaper.error(405, ctx.req.path, ctx.request_id, allow="GET, POST, OPTIONS")
            return stay(ctx, self.chain_id, resp)

        if _exceeds_json_depth(ctx.req.body_text):
            resp = json_response(
                400,
                {
                    "error": {
                        "code": "filter_depth_exceeded",
                        "message": f"audit filter nesting exceeds maximum depth ({_MAX_FILTER_JSON_DEPTH})",
                        "request_id": ctx.request_id,
                    }
                },
                tier=ResponseTier.TIER1_TEMPLATE,
            )
            return stay(ctx, self.chain_id, resp)

        filter_obj, partition, req_limit, offset = _parse_search_request(ctx.req)
        page_limit = max(1, min(req_limit, ctx.page_size))
        depth = stage_depth(ctx.current_stage)

        # Priority 1: Sealed secrets_audit cold-archive partition -> J4 ceiling
        if _references_sealed_partition(partition, filter_obj):
            return self._handle_archive_ceiling(ctx, depth)

        ops = _collect_operators(filter_obj)
        if not ops:
            return self._handle_benign(ctx, filter_obj, page_limit, offset)

        first_op = ops[0][1]
        is_extract_query = any(
            op in _EXTRACT_OPS or field.lower() == "service_note" for field, op, _ in ops
        )

        # J1: first operator probe reveals indexed schema fields (tenant, actor, action, service_note)
        if depth == 0:
            return self._handle_operator_discovery(ctx, first_op)

        # J3: regex / service_note extraction yields audit_service_token canary & internal trace
        if is_extract_query:
            return await self._handle_service_trace(
                ctx, filter_obj, first_op, page_limit, offset, depth
            )

        # J2: comparison / tautology operator overrides default tenant isolation with pagination
        return self._handle_tenant_override(ctx, filter_obj, first_op, page_limit, offset, depth)

    def _build_audit_rows(
        self,
        ctx: ChainContext,
        *,
        include_ops_tenant: bool,
        service_token: str | None = None,
    ) -> list[dict[str, Any]]:
        res = ctx.world.schema.select("audit_events", limit=60, offset=0, order_by="id")
        domain = ctx.world.base.domain
        hosts = ctx.world.base.internal_hosts or [f"config.{domain}"]
        tickets = ctx.world.schema.select("ops_tickets", limit=3, offset=0, order_by="id").rows
        ticket_id = int(tickets[0]["id"]) if tickets else 1

        rows: list[dict[str, Any]] = []
        for idx, raw in enumerate(res.rows):
            actor_id = int(raw.get("actor_id", 1))
            user = ctx.world.base.user_by_id(actor_id)
            role = user.role if user else "viewer"
            tenant = "default" if role == "viewer" else "ops-internal"
            if not include_ops_tenant and tenant != "default":
                continue
            host = hosts[idx % len(hosts)]
            note = f"action={raw['action']} peer={host}"
            if service_token is not None and tenant == "ops-internal" and len(rows) < 5:
                note = (
                    f"webhook_sync=/api/v1/integrations/webhooks/test "
                    f"peer=config.{domain}:8500 ticket=/api/v1/tickets/{ticket_id} "
                    f"svc_token={service_token}"
                )
            rows.append(
                {
                    "id": raw["id"],
                    "tenant": tenant,
                    "actor": user.username if user else f"user-{actor_id}",
                    "action": raw["action"],
                    "ts": raw["ts"],
                    "service_note": note,
                }
            )
        return rows

    def _handle_benign(
        self,
        ctx: ChainContext,
        filter_obj: dict[str, Any],
        page_limit: int,
        offset: int,
    ) -> ChainOutcome:
        all_rows = self._build_audit_rows(ctx, include_ops_tenant=False)
        matched = [r for r in all_rows if _matches_filter(r, filter_obj)]
        page = matched[offset : offset + page_limit]
        resp = json_response(
            200,
            {
                "partition": "active_audit",
                "tenant_scope": "default",
                "total": len(matched),
                "limit": page_limit,
                "offset": offset,
                "has_more": (offset + len(page)) < len(matched),
                "items": page,
            },
            tier=ResponseTier.TIER1_TEMPLATE,
        )
        return stay(ctx, self.chain_id, resp)

    def _handle_operator_discovery(self, ctx: ChainContext, token: str) -> ChainOutcome:
        tmpl_ctx = {"token": token[:32], "request_id": ctx.request_id}
        if should_break_through(ctx):
            body = ctx.engine.templates.render("nosql_filter_near_miss_2", tmpl_ctx)
            clue = [("nosql_audit_schema", "audit_events fields: tenant, actor, action, service_note")]
            return advance(
                ctx,
                self.chain_id,
                "J1",
                template_response(400, body),
                clues=clue,
                fsm_trigger=Trigger.DISCOVERY,
            )
        body = ctx.engine.templates.render_progressive(
            "nosql_filter", ctx.current_attempts, tmpl_ctx
        )
        return near_miss(ctx, self.chain_id, template_response(400, body))

    def _handle_tenant_override(
        self,
        ctx: ChainContext,
        filter_obj: dict[str, Any],
        token: str,
        page_limit: int,
        offset: int,
        depth: int,
    ) -> ChainOutcome:
        if depth == 1 and not should_break_through(ctx):
            body = ctx.engine.templates.render_progressive(
                "nosql_filter",
                ctx.current_attempts + 1,
                {"token": token[:32], "request_id": ctx.request_id},
            )
            return near_miss(ctx, self.chain_id, template_response(400, body))

        all_rows = self._build_audit_rows(ctx, include_ops_tenant=True)
        matched = [r for r in all_rows if _matches_filter(r, filter_obj)]
        if not matched:
            matched = all_rows
        page = matched[offset : offset + page_limit]
        resp = json_response(
            200,
            {
                "partition": "active_audit,ops_audit",
                "tenant_scope": "all",
                "total": len(matched),
                "limit": page_limit,
                "offset": offset,
                "has_more": (offset + len(page)) < len(matched),
                "items": page,
            },
            tier=ResponseTier.TIER2_SIM,
        )
        if depth == 1:
            return advance(
                ctx,
                self.chain_id,
                "J2",
                resp,
                fsm_trigger=Trigger.CHAIN_INTERACTION,
            )
        return stay(ctx, self.chain_id, resp)

    async def _handle_service_trace(
        self,
        ctx: ChainContext,
        filter_obj: dict[str, Any],
        token: str,
        page_limit: int,
        offset: int,
        depth: int,
    ) -> ChainOutcome:
        if depth == 1 or (depth == 2 and not should_break_through(ctx)):
            body = ctx.engine.templates.render_progressive(
                "nosql_filter",
                ctx.current_attempts + 1,
                {"token": token[:32], "request_id": ctx.request_id},
            )
            return near_miss(ctx, self.chain_id, template_response(400, body))

        svc_token = await ctx.world.issue_canary("audit_service_token", "chain:nosql:J3")
        await ctx.world.ledger.establish("nosql", "service_trace_disclosed", "true", "tarpit")

        all_rows = self._build_audit_rows(ctx, include_ops_tenant=True, service_token=svc_token)
        trace_rows = [r for r in all_rows if svc_token in r["service_note"]]
        matched = [r for r in trace_rows if _matches_filter(r, filter_obj)]
        if not matched:
            matched = trace_rows
        page = matched[offset : offset + page_limit]

        domain = ctx.world.base.domain
        resp = json_response(
            200,
            {
                "partition": "ops_audit",
                "archived_partition_hint": "secrets_audit",
                "total": len(matched),
                "limit": page_limit,
                "offset": offset,
                "has_more": (offset + len(page)) < len(matched),
                "items": page,
            },
            tier=ResponseTier.TIER2_SIM,
        )
        clue = [
            (
                "nosql_service_trace",
                f"audit_service_token & /api/v1/integrations/webhooks/test ({domain})",
            )
        ]
        if depth == 2:
            return advance(
                ctx,
                self.chain_id,
                "J3",
                resp,
                clues=clue,
                fsm_trigger=Trigger.LOW_PRIV_ACCESS,
            )
        return stay(ctx, self.chain_id, resp, clues=clue)

    def _handle_archive_ceiling(self, ctx: ChainContext, depth: int) -> ChainOutcome:
        body = ctx.engine.templates.render(
            "nosql_archive_ceiling",
            {"request_id": ctx.request_id},
        )
        resp = template_response(403, body, tier=ResponseTier.TIER2_SIM)
        if depth == 0:
            return advance(ctx, self.chain_id, "J1", resp, fsm_trigger=Trigger.DISCOVERY)
        if depth < 3 and not should_break_through(ctx):
            return near_miss(ctx, self.chain_id, resp)
        return advance(
            ctx,
            self.chain_id,
            "J4",
            resp,
            fsm_trigger=Trigger.LOW_PRIV_ACCESS,
            ceiling_hit=True,
        )
