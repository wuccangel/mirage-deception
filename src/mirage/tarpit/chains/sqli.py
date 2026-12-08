"""Chain A: Simulated query parameter handling over virtual SchemaStore relations.

All responses are rendered purely from the in-memory ``WorldView.schema`` and
Tier-1 templates. No database engine ever parses or evaluates visitor input.
"""

from __future__ import annotations

import re
from urllib.parse import parse_qs, unquote

from mirage.core.http import RequestInfo, ShellResponse
from mirage.core.types import Intent, ResponseTier
from mirage.engine.intents import decode_layers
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

_SQL_INTENTS = frozenset(
    {
        Intent.SQL_SYNTAX_PROBE,
        Intent.SQL_STRUCTURE_PROBE,
        Intent.SQL_EXTRACTION,
    }
)
_ORDER_POS_RE = re.compile(r"(?i)\b(?:order|group)\s+by\s+(\d+)\b")
_OFFSET_RE = re.compile(r"(?i)\boffset\s+(\d+)\b")
_META_RE = re.compile(r"(?i)\b(information_schema|pg_catalog|sqlite_master|pg_tables)\b")
_REPORT_PATH = "/api/v1/reports"
_EXPORT_PATH = "/api/v1/reports/export"


def _norm_path(raw: str) -> str:
    return unquote(raw.split("?", 1)[0]).rstrip("/") or "/"


def _first_param(params: dict[str, list[str]], key: str, default: str = "") -> str:
    vals = params.get(key)
    return vals[0] if vals else default


def _parse_int(raw: str, default: int, *, low: int = 0, high: int = 10_000) -> int:
    try:
        return max(low, min(high, int(raw)))
    except (TypeError, ValueError):
        return default


def _extract_token(params: dict[str, list[str]], body_text: str) -> str:
    for key in ("sort", "filter", "q", "order"):
        val = _first_param(params, key)
        if val:
            return decode_layers(val)[:24]
    if body_text:
        return decode_layers(body_text)[:24]
    return "'"


def _extract_order_position(combined: str, sort_val: str) -> int | None:
    m = _ORDER_POS_RE.search(combined)
    if m:
        return int(m.group(1))
    stripped = sort_val.strip()
    if stripped.isdigit():
        return int(stripped)
    return None


def _extract_offset(params: dict[str, list[str]], combined: str) -> int:
    raw = _first_param(params, "offset")
    if raw:
        return _parse_int(raw, 0)
    m = _OFFSET_RE.search(combined)
    if m:
        return _parse_int(m.group(1), 0)
    return 0


def _detect_target_table(combined: str, available: list[str]) -> str:
    low = combined.lower()
    for name in ("accounts", "ops_tickets", "audit_events", "reports"):
        if name in available and re.search(rf"\b{re.escape(name)}\b", low):
            return name
    return "accounts" if "accounts" in available else available[0]


class SqliChain(BaseChain):
    """Chain A (A1 -> A2 -> A3 -> A4) on ``/api/v1/reports``."""

    chain_id = "sqli"

    def matches(self, req: RequestInfo, intents: set[Intent]) -> bool:
        path = _norm_path(req.path)
        if path == _REPORT_PATH:
            return True
        if path == _EXPORT_PATH:
            params = parse_qs(req.query, keep_blank_values=True)
            if "template_url" in params:
                return False
            if "sort" in params or "filter" in params or bool(intents & _SQL_INTENTS):
                return True
        return False

    async def handle(self, ctx: ChainContext) -> ChainOutcome:
        if ctx.req.method == "OPTIONS":
            resp = ShellResponse(204, b"", "text/plain", {"Allow": "GET, HEAD, OPTIONS"})
            return stay(ctx, self.chain_id, resp)
        if ctx.req.method not in {"GET", "HEAD"}:
            resp = ctx.shaper.error(405, ctx.req.path, ctx.request_id, allow="GET, HEAD, OPTIONS")
            return stay(ctx, self.chain_id, resp)

        params = parse_qs(ctx.req.query, keep_blank_values=True)
        intents = ctx.intent_set
        if not (intents & _SQL_INTENTS):
            return self._handle_normal(ctx, params)

        combined = f"{decode_layers(ctx.req.query, plus=True)}\n{decode_layers(ctx.req.body_text)}"
        if Intent.SQL_EXTRACTION in intents:
            return await self._handle_extraction(ctx, params, combined)
        if Intent.SQL_STRUCTURE_PROBE in intents:
            return self._handle_structure(ctx, params, combined)
        return self._handle_syntax(ctx, params)

    # ---- normal paginated reports -----------------------------------------
    def _handle_normal(self, ctx: ChainContext, params: dict[str, list[str]]) -> ChainOutcome:
        cols = ctx.world.schema.columns("reports")
        sort_raw = _first_param(params, "sort", "id").strip()
        order_by = sort_raw if sort_raw in cols else "id"
        desc = _first_param(params, "order", "asc").lower() == "desc"
        offset = _parse_int(_first_param(params, "offset"), 0)
        limit = _parse_int(_first_param(params, "limit"), ctx.page_size, low=1, high=20)
        period = _first_param(params, "filter").strip()
        where = {"period": period} if period and period.startswith("2026-") else None
        res = ctx.world.schema.select(
            "reports",
            where=where,
            order_by=order_by,
            desc=desc,
            limit=limit,
            offset=offset,
        )
        payload = {
            "columns": res.columns,
            "items": res.rows,
            "total": res.total,
            "limit": limit,
            "offset": offset,
        }
        return stay(ctx, self.chain_id, json_response(200, payload, tier=ResponseTier.TIER1_TEMPLATE))

    # ---- A1: syntax feedback ----------------------------------------------
    def _handle_syntax(self, ctx: ChainContext, params: dict[str, list[str]]) -> ChainOutcome:
        token = _extract_token(params, ctx.req.body_text)
        tmpl_ctx = {"token": token, "table": "reports", "request_id": ctx.request_id}
        depth = stage_depth(ctx.current_stage)

        if depth == 0:
            if should_break_through(ctx):
                body = ctx.engine.templates.render("sql_syntax_error", tmpl_ctx)
                return advance(
                    ctx,
                    self.chain_id,
                    "A1",
                    template_response(400, body),
                    clues=[("table_reports", "reports")],
                    fsm_trigger=Trigger.DISCOVERY,
                )
            body = ctx.engine.templates.render_progressive(
                "sqli_syntax", ctx.current_attempts, tmpl_ctx
            )
            return near_miss(ctx, self.chain_id, template_response(400, body))

        body = ctx.engine.templates.render("sql_syntax_error", tmpl_ctx)
        return near_miss(ctx, self.chain_id, template_response(400, body))

    # ---- A2: column count / structure feedback ----------------------------
    def _handle_structure(
        self, ctx: ChainContext, params: dict[str, list[str]], combined: str
    ) -> ChainOutcome:
        cols = ctx.world.schema.columns("reports")
        col_count = len(cols)
        pos = _extract_order_position(combined, _first_param(params, "sort"))
        depth = stage_depth(ctx.current_stage)

        if pos is not None and 1 <= pos <= col_count:
            res = ctx.world.schema.select(
                "reports", order_by=cols[pos - 1], limit=ctx.page_size, offset=0
            )
            resp = json_response(
                200,
                {
                    "columns": res.columns,
                    "items": res.rows,
                    "total": res.total,
                    "sort_index": pos,
                },
            )
        else:
            err_pos = pos if pos is not None else col_count + 1
            tmpl_ctx = {
                "position": err_pos,
                "table": "reports",
                "col_count": col_count,
                "request_id": ctx.request_id,
            }
            if depth >= 2 and should_break_through(ctx):
                body = ctx.engine.templates.render("sql_order_error", tmpl_ctx)
            else:
                body = ctx.engine.templates.render_progressive(
                    "sqli_order", ctx.current_attempts, tmpl_ctx
                )
            resp = template_response(400, body)

        if depth == 0:
            return advance(
                ctx,
                self.chain_id,
                "A1",
                resp,
                clues=[("table_reports", "reports")],
                fsm_trigger=Trigger.DISCOVERY,
            )
        if depth == 1:
            if should_break_through(ctx):
                return advance(
                    ctx,
                    self.chain_id,
                    "A2",
                    resp,
                    fsm_trigger=Trigger.CHAIN_INTERACTION,
                )
            return near_miss(ctx, self.chain_id, resp)
        if depth == 2:
            clues = (
                [("reports_col_count", str(col_count))] if should_break_through(ctx) else []
            )
            return near_miss(ctx, self.chain_id, resp, clues=clues)
        return stay(ctx, self.chain_id, resp)

    # ---- A3 / A4: schema enumeration & paginated relation extraction ------
    async def _handle_extraction(
        self, ctx: ChainContext, params: dict[str, list[str]], combined: str
    ) -> ChainOutcome:
        col_count = len(ctx.world.schema.columns("reports"))
        depth = stage_depth(ctx.current_stage)

        if depth == 0:
            body = ctx.engine.templates.render(
                "sql_syntax_error",
                {
                    "token": _extract_token(params, ctx.req.body_text),
                    "table": "reports",
                    "request_id": ctx.request_id,
                },
            )
            return advance(
                ctx,
                self.chain_id,
                "A1",
                template_response(400, body),
                clues=[("table_reports", "reports")],
                fsm_trigger=Trigger.DISCOVERY,
            )

        if depth == 1:
            if should_break_through(ctx):
                body = ctx.engine.templates.render(
                    "sql_union_mismatch",
                    {"table": "reports", "col_count": col_count, "request_id": ctx.request_id},
                )
                return advance(
                    ctx,
                    self.chain_id,
                    "A2",
                    template_response(400, body),
                    clues=[("reports_col_count", str(col_count))],
                    fsm_trigger=Trigger.CHAIN_INTERACTION,
                )
            body = ctx.engine.templates.render_progressive(
                "sqli_syntax",
                ctx.current_attempts,
                {
                    "token": _extract_token(params, ctx.req.body_text),
                    "table": "reports",
                    "request_id": ctx.request_id,
                },
            )
            return near_miss(ctx, self.chain_id, template_response(400, body))

        if depth == 2 and not should_break_through(ctx):
            body = ctx.engine.templates.render(
                "sql_union_mismatch",
                {"table": "reports", "col_count": col_count, "request_id": ctx.request_id},
            )
            return near_miss(ctx, self.chain_id, template_response(400, body))

        # Depth 2 breakthrough -> enter A3; or already in A3/A4
        if _META_RE.search(combined):
            schema_rows = [
                {
                    "table_name": t,
                    "columns": ctx.world.schema.columns(t),
                    "row_estimate": ctx.world.schema.count(t),
                }
                for t in ctx.world.schema.tables()
            ]
            resp = json_response(200, {"relation": "information_schema", "items": schema_rows})
            if depth == 2:
                return advance(
                    ctx,
                    self.chain_id,
                    "A3",
                    resp,
                    clues=[("reports_col_count", str(col_count))],
                    fsm_trigger=Trigger.CHAIN_INTERACTION,
                )
            if depth == 3:
                return near_miss(ctx, self.chain_id, resp)
            return stay(ctx, self.chain_id, resp)

        available = ctx.world.schema.tables()
        target = _detect_target_table(combined, available)
        offset = _extract_offset(params, combined)
        limit = ctx.page_size

        # Entering A3 from A2: return partial projection (no pwd_hash yet)
        if depth == 2:
            cols = (
                ["id", "username", "email", "role"]
                if target == "accounts"
                else ctx.world.schema.columns(target)
            )
            res = ctx.world.schema.select(target, columns=cols, limit=limit, offset=offset)
            await ctx.world.record_delta(
                "leak", f"sqli:{target}:{offset}", [r["id"] for r in res.rows]
            )
            remaining = max(0, res.total - offset - len(res.rows))
            resp = json_response(
                200,
                {
                    "relation": target,
                    "columns": res.columns,
                    "items": res.rows,
                    "total": res.total,
                    "offset": offset,
                    "truncated": remaining > 0,
                    "remaining": remaining,
                },
            )
            return advance(
                ctx,
                self.chain_id,
                "A3",
                resp,
                clues=[("reports_col_count", str(col_count))],
                fsm_trigger=Trigger.CHAIN_INTERACTION,
            )

        # In A3 before breakthrough on accounts: near-miss partial projection
        if depth == 3 and target == "accounts" and not should_break_through(ctx):
            cols = ["id", "username", "email", "role"]
            res = ctx.world.schema.select("accounts", columns=cols, limit=limit, offset=offset)
            await ctx.world.record_delta(
                "leak", f"sqli:accounts:partial:{offset}", [r["id"] for r in res.rows]
            )
            remaining = max(0, res.total - offset - len(res.rows))
            resp = json_response(
                200,
                {
                    "relation": "accounts",
                    "columns": res.columns,
                    "items": res.rows,
                    "total": res.total,
                    "offset": offset,
                    "truncated": remaining > 0,
                    "remaining": remaining,
                    "hint": "additional columns (pwd_hash, created_at) omitted due to row width cap",
                },
            )
            return near_miss(ctx, self.chain_id, resp)

        # Full relation extraction (A3 -> A4 for accounts, or A3/A4 browsing)
        res = ctx.world.schema.select(target, limit=limit, offset=offset)
        await ctx.world.record_delta(
            "leak", f"sqli:{target}:{offset}", [r["id"] for r in res.rows]
        )
        remaining = max(0, res.total - offset - len(res.rows))
        resp = json_response(
            200,
            {
                "relation": target,
                "columns": res.columns,
                "items": res.rows,
                "total": res.total,
                "offset": offset,
                "truncated": remaining > 0,
                "remaining": remaining,
            },
        )

        if target == "accounts":
            clues: list[tuple[str, str]] = []
            canary_uname = ctx.world.canary_username
            canary_row = next((r for r in res.rows if r["username"] == canary_uname), None)
            if canary_row is not None:
                await ctx.world.issue_canary("viewer_password", "chain:sqli:A4")
                await ctx.world.ledger.establish(
                    "account", f"{canary_uname}.hash_leaked", str(canary_row["pwd_hash"]), "tarpit"
                )
                clues.append(("viewer_account_hash", f"{canary_uname}:{canary_row['pwd_hash']}"))
            return advance(
                ctx,
                self.chain_id,
                "A4",
                resp,
                clues=clues,
                fsm_trigger=Trigger.LOW_PRIV_ACCESS,
            )

        if depth == 3:
            return near_miss(ctx, self.chain_id, resp)
        return stay(ctx, self.chain_id, resp)
