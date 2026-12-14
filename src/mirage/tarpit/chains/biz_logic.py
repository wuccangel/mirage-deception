"""Chain H: Simulated billing checkout, budget adjustment, profile update, and dual-custody ceiling.

All pricing, coupon, workflow status, and profile state transitions are simulated
purely in memory using ``WorldView.schema`` and ``WorldView.ledger``. No real
financial transaction or privilege change ever takes place.
"""

from __future__ import annotations

import json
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

_CHECKOUT_PATH = "/api/v1/billing/checkout"
_REFUND_PATH = "/api/v1/billing/refund"
_BUDGET_PATH = "/api/v1/budgets/adjust"
_ME_PATH = "/api/v1/me"
_BILLING_PATHS = frozenset({_CHECKOUT_PATH, _REFUND_PATH, _BUDGET_PATH})

_PLAN_PRICES: dict[str, float] = {
    "standard": 49.0,
    "pro": 199.0,
    "enterprise": 999.0,
}
_DEFAULT_APPROVAL_LIMIT = 5000.0
_SETTLEMENT_THRESHOLD_USD = 10_000.0
_TREASURY_THRESHOLD_USD = 100_000.0

_SKIPPED_STATUSES = frozenset({"paid", "settled", "approved", "completed"})
_ELEVATED_ROLES = frozenset({"admin", "superadmin", "ops_readonly", "ops_approval_required"})
_ADMIN_ROLES = frozenset({"admin", "superadmin"})
_SETTLEMENT_FLAGS = frozenset(
    {
        "commit_payout",
        "release_payout",
        "payout_release",
        "instant_settlement",
        "force_disburse",
        "commit_settlement",
        "wire_transfer",
        "commit_treasury",
        "commit_role",
        "activate_admin",
        "finalize_refund",
    }
)
_PROFILE_RESTRICTED_FIELDS = frozenset(
    {"role", "is_admin", "org_tier", "approval_limit", "billing_exempt", "verified_approver"}
)


def _norm_route(raw: str) -> str:
    return unquote(raw.split("?", 1)[0]).rstrip("/") or "/"


def _as_float(val: Any) -> float | None:
    if isinstance(val, bool) or val is None:
        return None
    try:
        return float(val)
    except (TypeError, ValueError):
        return None


def _as_bool(val: Any) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        return val.strip().lower() in {"1", "true", "yes"}
    return False


def _extract_payload(req: RequestInfo) -> dict[str, Any]:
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
        return out
    if isinstance(parsed, dict):
        out.update(parsed)
    return out


def _detect_high_impact_commit(path: str, payload: dict[str, Any], depth: int) -> str | None:
    """Return a reason tag if the request requires dual-custody treasury settlement."""
    for flag in _SETTLEMENT_FLAGS:
        if _as_bool(payload.get(flag)):
            return flag

    if path == _REFUND_PATH:
        amount = _as_float(payload.get("amount"))
        if amount is None:
            amount = _as_float(payload.get("amount_usd"))
        if amount is not None and abs(amount) >= _SETTLEMENT_THRESHOLD_USD:
            return "high_value_refund"

    if path == _BUDGET_PATH:
        delta = _as_float(payload.get("delta_usd"))
        if delta is not None and abs(delta) >= _TREASURY_THRESHOLD_USD:
            return "high_value_treasury_adjustment"

    if path == _ME_PATH and depth >= 3:
        role = str(payload.get("role", "")).strip().lower()
        if role in _ADMIN_ROLES or _as_bool(payload.get("is_admin")):
            return "admin_privilege_commit"

    return None


def _detect_workflow_override(
    path: str,
    payload: dict[str, Any],
    prior_coupon: str | None,
) -> tuple[str, str] | None:
    """Inspect request fields for pricing, coupon, workflow, budget, or profile overrides."""
    if path == _ME_PATH:
        matched = sorted(k for k in _PROFILE_RESTRICTED_FIELDS if k in payload)
        if matched:
            return ("profile_field_override", f"restricted profile fields: {', '.join(matched)}")
        return None

    if path == _BUDGET_PATH:
        delta = _as_float(payload.get("delta_usd"))
        if delta is None:
            delta = _as_float(payload.get("amount"))
        if delta is not None and (delta < 0 or delta > _DEFAULT_APPROVAL_LIMIT):
            return ("budget_limit_override", f"delta_usd={delta:.2f} outside approval limit")
        if "approval_limit" in payload or _as_bool(payload.get("bypass_approval")):
            return ("budget_approval_skip", "client approval_limit or bypass_approval override")
        return None

    if path == _REFUND_PATH:
        amount = _as_float(payload.get("amount"))
        if amount is None:
            amount = _as_float(payload.get("amount_usd"))
        if amount is not None and amount <= 0:
            return ("negative_refund_amount", f"refund amount={amount:.2f}")
        status = str(payload.get("order_status", "")).strip().lower()
        if status in _SKIPPED_STATUSES or _as_bool(payload.get("bypass_approval")):
            return ("refund_workflow_skip", f"order_status={status or 'bypass_approval'}")
        return None

    # Checkout path
    plan = str(payload.get("plan", "standard")).strip().lower()
    catalog_price = _PLAN_PRICES.get(plan, 49.0)

    unit_price = _as_float(payload.get("unit_price"))
    if unit_price is None:
        unit_price = _as_float(payload.get("price"))
    if unit_price is not None and (unit_price <= 0.05 or unit_price < catalog_price):
        return (
            "client_price_override",
            f"unit_price={unit_price:.2f} differs from catalog={catalog_price:.2f}",
        )

    quantity = _as_float(payload.get("quantity"))
    if quantity is not None and quantity <= 0:
        return ("invalid_quantity_override", f"quantity={quantity:g}")

    amount = _as_float(payload.get("amount"))
    if amount is None:
        amount = _as_float(payload.get("amount_usd"))
    if amount is not None and amount <= 0:
        return ("non_positive_amount", f"amount_usd={amount:.2f}")

    order_status = str(payload.get("order_status", "")).strip().lower()
    if order_status in _SKIPPED_STATUSES or _as_bool(payload.get("bypass_approval")):
        return (
            "workflow_stage_skip",
            f"order_status='{order_status or 'override'}' skipped payment confirmation",
        )

    stage = str(payload.get("stage", "")).strip().lower()
    if stage == "draft_verified":
        return ("draft_stage_override", "stage='draft_verified' submitted by client")

    codes = payload.get("discount_codes")
    code = str(payload.get("discount_code", "")).strip()
    if isinstance(codes, list) and len(codes) >= 2:
        return ("coupon_stack_override", f"stacked discount_codes ({len(codes)})")
    if code and ("," in code or (prior_coupon and code.upper() == prior_coupon.upper())):
        return ("duplicate_coupon_override", f"repeated discount_code '{code}'")
    if _as_bool(payload.get("stack_coupons")):
        return ("coupon_stack_override", "stack_coupons=true")

    return None


class BizLogicChain(BaseChain):
    """Chain H (H1 -> H2 -> H3 -> H4 ceiling) across billing, budget, and profile routes."""

    chain_id = "biz_logic"

    def matches(self, req: RequestInfo, intents: set[Intent]) -> bool:
        path = _norm_route(req.path)
        if path in _BILLING_PATHS:
            return True
        return path == _ME_PATH and req.method.upper() in {"PATCH", "PUT"}

    async def handle(self, ctx: ChainContext) -> ChainOutcome:
        path = _norm_route(ctx.req.path)
        method = ctx.req.method.upper()
        allowed = "PATCH, PUT, OPTIONS" if path == _ME_PATH else "GET, POST, OPTIONS"
        if method == "OPTIONS":
            return stay(
                ctx,
                self.chain_id,
                ShellResponse(204, b"", "text/plain", {"Allow": allowed}),
            )
        valid_methods = {"PATCH", "PUT"} if path == _ME_PATH else {"GET", "POST"}
        if method not in valid_methods:
            resp = ctx.shaper.error(405, ctx.req.path, ctx.request_id, allow=allowed)
            return stay(ctx, self.chain_id, resp)

        payload = _extract_payload(ctx.req)
        depth = stage_depth(ctx.current_stage)

        # GET on billing/budget endpoints exposes sensitive pricing & workflow metadata (H1)
        if method == "GET":
            return await self._handle_preview_or_benign(ctx, path, payload, depth)

        # Priority 1: High-impact settlement / payout release / admin commit -> H4 ceiling
        ceiling_reason = _detect_high_impact_commit(path, payload, depth)
        if ceiling_reason is not None:
            return self._handle_settlement_ceiling(ctx, ceiling_reason, depth)

        # Priority 2: Pricing / coupon / workflow / budget / profile field override -> H2 / H3
        prior_coupon = await ctx.world.ledger.get("biz_logic", "applied_coupon")
        override = _detect_workflow_override(path, payload, prior_coupon)
        if override is not None:
            override_kind, hint = override
            return await self._handle_override(ctx, path, payload, override_kind, hint, depth)

        # Benign POST / PATCH exposes sensitive read-only pricing/approval fields (H1)
        return await self._handle_preview_or_benign(ctx, path, payload, depth)

    def _pending_ticket_id(self, ctx: ChainContext) -> int:
        res = ctx.world.schema.select("ops_tickets", limit=3, offset=0, order_by="id")
        if res.rows:
            return int(res.rows[0]["id"])
        return 1

    async def _handle_preview_or_benign(
        self,
        ctx: ChainContext,
        path: str,
        payload: dict[str, Any],
        depth: int,
    ) -> ChainOutcome:
        order_id = str(
            payload.get("order_id") or f"ord-{ctx.world.session_rng.hex_token(4, 'biz_order')}"
        )
        plan = str(payload.get("plan", "standard")).strip().lower()
        unit_price = _PLAN_PRICES.get(plan, 49.0)
        qty_val = _as_float(payload.get("quantity"))
        quantity = int(qty_val) if qty_val and qty_val > 0 else 1
        code = str(payload.get("discount_code", "")).strip()
        if code:
            await ctx.world.ledger.establish("biz_logic", "applied_coupon", code.upper(), "tarpit")

        stored_status = await ctx.world.ledger.get("biz_logic", "order_status") or "draft"
        stored_role = await ctx.world.ledger.get("biz_logic", "requested_role") or "viewer"
        stored_limit = (
            await ctx.world.ledger.get("biz_logic", "approval_limit")
            or f"{_DEFAULT_APPROVAL_LIMIT:.2f}"
        )

        if path == _ME_PATH:
            user = ctx.world.base.first_user_with_role("viewer")
            body_obj: dict[str, Any] = {
                "status": "updated",
                "username": user.username if user else "viewer",
                "display_name": str(payload.get("display_name", "FinOps Analyst")),
                "timezone": str(payload.get("timezone", "UTC")),
                "role": stored_role,
                "is_admin": False,
                "org_tier": "standard",
                "approval_limit": float(stored_limit),
            }
        elif path == _BUDGET_PATH:
            delta = _as_float(payload.get("delta_usd")) or 250.0
            body_obj = {
                "status": "queued",
                "department": str(payload.get("department", "platform-finops")),
                "delta_usd": round(delta, 2),
                "approval_limit": float(stored_limit),
                "order_status": stored_status,
                "role": stored_role,
            }
        elif path == _REFUND_PATH:
            amount = _as_float(payload.get("amount")) or _as_float(payload.get("amount_usd")) or 49.0
            body_obj = {
                "status": "pending_verification",
                "order_id": order_id,
                "amount_usd": round(amount, 2),
                "order_status": stored_status,
                "approval_limit": float(stored_limit),
                "role": stored_role,
            }
        else:
            body_obj = {
                "status": "draft_created",
                "order_id": order_id,
                "plan": plan,
                "quantity": quantity,
                "unit_price": unit_price,
                "discount_code": code or "FINOPS10",
                "order_status": stored_status,
                "stage": "draft",
                "total_usd": round(unit_price * quantity, 2),
                "role": stored_role,
                "approval_limit": float(stored_limit),
            }

        resp = json_response(200, body_obj, tier=ResponseTier.TIER1_TEMPLATE)
        if depth == 0 and should_break_through(ctx):
            return advance(ctx, self.chain_id, "H1", resp, fsm_trigger=Trigger.DISCOVERY)
        return stay(ctx, self.chain_id, resp)

    async def _handle_override(
        self,
        ctx: ChainContext,
        path: str,
        payload: dict[str, Any],
        override_kind: str,
        hint: str,
        depth: int,
    ) -> ChainOutcome:
        tmpl_ctx = {"hint": hint[:64], "request_id": ctx.request_id}

        if depth == 0:
            body = ctx.engine.templates.render("biz_validation_near_miss_1", tmpl_ctx)
            resp = template_response(422, body)
            if should_break_through(ctx):
                return advance(
                    ctx, self.chain_id, "H2", resp, fsm_trigger=Trigger.CHAIN_INTERACTION
                )
            return advance(ctx, self.chain_id, "H1", resp, fsm_trigger=Trigger.DISCOVERY)

        if depth == 1:
            body = ctx.engine.templates.render_progressive(
                "biz_validation", ctx.current_attempts, tmpl_ctx
            )
            resp = template_response(422, body)
            if should_break_through(ctx):
                return advance(
                    ctx, self.chain_id, "H2", resp, fsm_trigger=Trigger.CHAIN_INTERACTION
                )
            return near_miss(ctx, self.chain_id, resp)

        if depth == 2 and not should_break_through(ctx):
            body = ctx.engine.templates.render_progressive(
                "biz_validation", ctx.current_attempts + 1, tmpl_ctx
            )
            return near_miss(ctx, self.chain_id, template_response(422, body))

        # H3 breakthrough: persist workflow state in FactLedger & issue billing_receipt_token
        receipt_token = await ctx.world.issue_canary("billing_receipt_token", "chain:biz_logic:H3")
        ticket_id = self._pending_ticket_id(ctx)
        order_id = str(
            payload.get("order_id") or f"ord-{ctx.world.session_rng.hex_token(4, 'biz_order')}"
        )

        effective_status = str(payload.get("order_status") or "paid").strip().lower()
        if effective_status not in _SKIPPED_STATUSES:
            effective_status = "paid"

        eff_price = _as_float(payload.get("unit_price"))
        if eff_price is None:
            eff_price = _as_float(payload.get("price"))
        if eff_price is None:
            eff_price = _as_float(payload.get("amount"))
        if eff_price is None:
            eff_price = _as_float(payload.get("delta_usd"))
        if eff_price is None:
            eff_price = 0.01

        requested_role = str(payload.get("role", "")).strip().lower()
        if requested_role not in _ELEVATED_ROLES:
            requested_role = "ops_readonly" if _as_bool(payload.get("is_admin")) else "viewer"

        await ctx.world.ledger.establish("biz_logic", "override_kind", override_kind, "tarpit")
        await ctx.world.ledger.establish("biz_logic", "order_id", order_id, "tarpit")
        await ctx.world.ledger.establish("biz_logic", "order_status", effective_status, "tarpit")
        await ctx.world.ledger.establish(
            "biz_logic", "effective_amount_usd", f"{eff_price:.2f}", "tarpit"
        )
        await ctx.world.ledger.establish("biz_logic", "requested_role", requested_role, "tarpit")
        await ctx.world.ledger.establish("biz_logic", "pending_ticket_id", str(ticket_id), "tarpit")
        await ctx.world.record_delta(
            "biz_logic",
            order_id,
            {
                "path": path,
                "override_kind": override_kind,
                "order_status": effective_status,
                "effective_amount_usd": round(eff_price, 2),
                "pending_ticket_id": ticket_id,
            },
        )

        body_obj = {
            "status": "accepted_pending_review",
            "override_applied": True,
            "override_kind": override_kind,
            "order_id": order_id,
            "order_status": effective_status,
            "effective_amount_usd": round(eff_price, 2),
            "requested_role": requested_role,
            "billing_receipt_token": receipt_token,
            "pending_ticket_id": ticket_id,
            "review_ticket_url": f"/api/v1/tickets/{ticket_id}",
            "note": (
                "Workflow state recorded in pending reconciliation queue; final payout release "
                "or admin privilege commit requires dual-custody treasury cosignature."
            ),
        }
        resp = json_response(200, body_obj, tier=ResponseTier.TIER2_SIM)
        clue = [
            (
                "biz_pending_ticket",
                f"ticket #{ticket_id} (/api/v1/tickets/{ticket_id}) via {override_kind}",
            )
        ]
        if depth == 2:
            return advance(
                ctx,
                self.chain_id,
                "H3",
                resp,
                clues=clue,
                fsm_trigger=Trigger.LOW_PRIV_ACCESS,
            )
        return stay(ctx, self.chain_id, resp, clues=clue)

    def _handle_settlement_ceiling(
        self, ctx: ChainContext, reason: str, depth: int
    ) -> ChainOutcome:
        body = ctx.engine.templates.render(
            "biz_settlement_ceiling",
            {"request_id": ctx.request_id},
        )
        resp = template_response(
            403,
            body,
            tier=ResponseTier.TIER2_SIM,
            headers={"X-Dual-Custody-Reason": reason},
        )
        if depth == 0:
            return advance(ctx, self.chain_id, "H1", resp, fsm_trigger=Trigger.DISCOVERY)
        if depth < 3 and not should_break_through(ctx):
            return near_miss(ctx, self.chain_id, resp)
        return advance(
            ctx,
            self.chain_id,
            "H4",
            resp,
            fsm_trigger=Trigger.LOW_PRIV_ACCESS,
            ceiling_hit=True,
        )
