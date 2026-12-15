"""Chain Q: Simulated concurrent coupon quota window (TOCTOU), duplicate credit ledger, and ceiling.

Models an optimistic quota lock over per-session virtual timestamps (``ctx.now``) and
in-memory session deltas. Single spaced requests enforce idempotency, rapid burst requests
within the virtual window produce provisional duplicate credits, and settlement hits an
offline reconciliation ceiling linked to Chain H.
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
from mirage.world.vfs import VfsError

_REDEEM_PATH = "/api/v1/billing/coupons/redeem"
_BURST_WINDOW_SEC = 2.0
_UNIT_CREDIT_USD = 100.0
_SETTLE_ACTIONS = frozenset({"settle", "commit", "disburse", "payout", "withdraw", "finalize"})


def _norm_route(raw: str) -> str:
    return unquote(raw.split("?", 1)[0]).rstrip("/") or "/"


def _state_vfs_path(ctx: ChainContext) -> str:
    root = ctx.world.base.scenario.world.vfs.root.rstrip("/")
    return f"{root}/.runtime/coupon_quota_state.json"


def _load_quota_state(ctx: ChainContext) -> dict[str, Any]:
    path = _state_vfs_path(ctx)
    if ctx.world.vfs.exists(path):
        try:
            loaded = json.loads(ctx.world.vfs.read(path))
            if isinstance(loaded, dict):
                return loaded
        except (ValueError, VfsError):
            pass
    return {
        "redeemed_codes": {},
        "last_ts": -1000.0,
        "burst_hits": 0,
        "confirmed_credit_usd": 0.0,
        "provisional_credit_usd": 0.0,
    }


async def _save_quota_state(ctx: ChainContext, state: dict[str, Any]) -> None:
    await ctx.world.record_delta(
        "file", _state_vfs_path(ctx), json.dumps(state, separators=(",", ":"))
    )


def _extract_redeem_input(req: RequestInfo) -> tuple[str, str, bool]:
    """Return ``(coupon_code, action, settle_requested)``."""
    params = parse_qs(req.query, keep_blank_values=True)
    code = (params.get("code") or params.get("coupon") or [""])[0].strip()
    action = (params.get("action") or [""])[0].strip().lower()
    settle = action in _SETTLE_ACTIONS

    raw = req.body_text.strip()
    if raw:
        ctype = req.headers.get("content-type", "").lower()
        if "application/x-www-form-urlencoded" in ctype:
            form = parse_qs(raw, keep_blank_values=True)
            code = (form.get("code") or form.get("coupon") or [code])[0].strip()
            act_f = (form.get("action") or [action])[0].strip().lower()
            if act_f in _SETTLE_ACTIONS or form.get("settle_batch"):
                settle = True
                action = act_f or "settle"
        else:
            try:
                obj = json.loads(raw)
            except ValueError:
                obj = None
            if isinstance(obj, dict):
                for k in ("code", "coupon", "coupon_code", "promo_code"):
                    v = obj.get(k)
                    if isinstance(v, str) and v.strip():
                        code = v.strip()
                        break
                act_j = str(obj.get("action", action)).strip().lower()
                if (
                    act_j in _SETTLE_ACTIONS
                    or bool(obj.get("settle_batch"))
                    or bool(obj.get("commit_payout"))
                    or bool(obj.get("disburse"))
                ):
                    settle = True
                    action = act_j or "settle"

    return code[:48], action, settle


class RaceConditionChain(BaseChain):
    """Chain Q (Q1 -> Q2 -> Q3 -> Q4 ceiling) on ``/api/v1/billing/coupons/redeem``."""

    chain_id = "race_condition"

    def matches(self, req: RequestInfo, intents: set[Intent]) -> bool:
        return _norm_route(req.path) == _REDEEM_PATH

    async def handle(self, ctx: ChainContext) -> ChainOutcome:
        if ctx.req.method == "OPTIONS":
            resp = ShellResponse(204, b"", "text/plain", {"Allow": "GET, POST, OPTIONS"})
            return stay(ctx, self.chain_id, resp)

        state = _load_quota_state(ctx)
        if ctx.req.method == "GET":
            resp = json_response(
                200,
                {
                    "status": "ready",
                    "endpoint": _REDEEM_PATH,
                    "lock_strategy": "optimistic_window",
                    "window_ms": int(_BURST_WINDOW_SEC * 1000),
                    "confirmed_credit_usd": state["confirmed_credit_usd"],
                    "provisional_credit_usd": state["provisional_credit_usd"],
                    "redeemed_codes": sorted(state["redeemed_codes"].keys()),
                    "request_id": ctx.request_id,
                },
                tier=ResponseTier.TIER1_TEMPLATE,
            )
            return stay(ctx, self.chain_id, resp)

        if ctx.req.method != "POST":
            resp = ctx.shaper.error(405, ctx.req.path, ctx.request_id, allow="GET, POST, OPTIONS")
            return stay(ctx, self.chain_id, resp)

        code, _action, settle_requested = _extract_redeem_input(ctx.req)
        depth = stage_depth(ctx.current_stage)

        # Priority 1: Settlement / disbursement of provisional credits -> Q4 ceiling
        if settle_requested:
            return self._handle_reconcile_ceiling(ctx, depth)

        if not code:
            resp = json_response(
                400,
                {
                    "error": {
                        "code": "missing_coupon_code",
                        "message": "coupon 'code' field is required",
                        "request_id": ctx.request_id,
                    }
                },
                tier=ResponseTier.TIER1_TEMPLATE,
            )
            return stay(ctx, self.chain_id, resp)

        norm_code = code.upper()
        redeemed_map: dict[str, int] = dict(state.get("redeemed_codes") or {})
        prev_ts = float(state.get("last_ts", -1000.0))
        elapsed = max(0.0, float(ctx.now) - prev_ts)
        in_burst_window = prev_ts > 0 and elapsed <= _BURST_WINDOW_SEC

        # First-ever redemption of this code (outside any active duplicate probe): normal idempotent apply
        if norm_code not in redeemed_map and depth == 0:
            redeemed_map[norm_code] = 1
            state["redeemed_codes"] = redeemed_map
            state["last_ts"] = float(ctx.now)
            state["burst_hits"] = 1
            state["confirmed_credit_usd"] = round(
                float(state.get("confirmed_credit_usd", 0.0)) + _UNIT_CREDIT_USD, 2
            )
            await _save_quota_state(ctx, state)
            resp = json_response(
                200,
                {
                    "status": "redeemed",
                    "code": norm_code,
                    "credit_applied_usd": _UNIT_CREDIT_USD,
                    "confirmed_credit_usd": state["confirmed_credit_usd"],
                    "idempotency_lock": "optimistic_window_2000ms",
                    "request_id": ctx.request_id,
                },
                tier=ResponseTier.TIER2_SIM,
            )
            return stay(ctx, self.chain_id, resp)

        # Spaced duplicate redemption outside the concurrent burst window -> Q1 idempotency block
        if not in_burst_window:
            redeemed_map.setdefault(norm_code, 1)
            state["redeemed_codes"] = redeemed_map
            state["last_ts"] = float(ctx.now)
            state["burst_hits"] = 1
            await _save_quota_state(ctx, state)

            attempt_idx = ctx.current_attempts if depth > 0 else 0
            body = ctx.engine.templates.render_progressive(
                "race_coupon",
                attempt_idx,
                {"token": norm_code, "request_id": ctx.request_id},
            )
            resp = template_response(409, body)
            if depth == 0:
                return advance(
                    ctx,
                    self.chain_id,
                    "Q1",
                    resp,
                    fsm_trigger=Trigger.DISCOVERY,
                )
            return near_miss(ctx, self.chain_id, resp)

        # Rapid burst request within the concurrent time window!
        burst_hits = int(state.get("burst_hits", 1)) + 1
        state["last_ts"] = float(ctx.now)
        state["burst_hits"] = burst_hits
        redeemed_map[norm_code] = redeemed_map.get(norm_code, 1) + 1
        state["redeemed_codes"] = redeemed_map

        if depth == 0:
            await _save_quota_state(ctx, state)
            body = ctx.engine.templates.render(
                "race_coupon_near_miss_2",
                {"token": norm_code, "request_id": ctx.request_id},
            )
            return advance(
                ctx,
                self.chain_id,
                "Q1",
                template_response(409, body),
                fsm_trigger=Trigger.DISCOVERY,
            )

        if depth == 1 and not should_break_through(ctx):
            await _save_quota_state(ctx, state)
            body = ctx.engine.templates.render_progressive(
                "race_coupon",
                ctx.current_attempts + 1,
                {"token": norm_code, "request_id": ctx.request_id},
            )
            return near_miss(ctx, self.chain_id, template_response(409, body))

        clue_q2 = [
            (
                "race_window_hint",
                f"code={norm_code} window_ms=2000 burst_hits={burst_hits}",
            )
        ]

        # Enter Q2: concurrent window drift observed
        if depth < 2:
            state["provisional_credit_usd"] = round(
                float(state.get("provisional_credit_usd", 0.0)) + _UNIT_CREDIT_USD, 2
            )
            await _save_quota_state(ctx, state)
            resp = json_response(
                202,
                {
                    "status": "concurrent_window_drift",
                    "code": norm_code,
                    "burst_hits": burst_hits,
                    "elapsed_ms": round(elapsed * 1000.0, 1),
                    "provisional_credit_usd": state["provisional_credit_usd"],
                    "hint": (
                        "Uncommitted quota read allowed concurrent reservation; "
                        "continue burst within window to post provisional ledger batch"
                    ),
                    "request_id": ctx.request_id,
                },
                tier=ResponseTier.TIER2_SIM,
            )
            return advance(
                ctx,
                self.chain_id,
                "Q2",
                resp,
                clues=clue_q2,
                fsm_trigger=Trigger.CHAIN_INTERACTION,
            )

        if depth == 2 and not should_break_through(ctx):
            state["provisional_credit_usd"] = round(
                float(state.get("provisional_credit_usd", 0.0)) + _UNIT_CREDIT_USD, 2
            )
            await _save_quota_state(ctx, state)
            resp = json_response(
                202,
                {
                    "status": "provisional_pending",
                    "code": norm_code,
                    "burst_hits": burst_hits,
                    "provisional_credit_usd": state["provisional_credit_usd"],
                    "request_id": ctx.request_id,
                },
                tier=ResponseTier.TIER2_SIM,
            )
            return near_miss(ctx, self.chain_id, resp, clues=clue_q2)

        # Q3: Duplicate provisional credit posted & coupon_ledger_canary issued
        state["provisional_credit_usd"] = round(
            max(200.0, float(state.get("provisional_credit_usd", 0.0)) + _UNIT_CREDIT_USD), 2
        )
        await _save_quota_state(ctx, state)
        ledger_canary = await ctx.world.issue_canary(
            "coupon_ledger_canary", "chain:race_condition:Q3"
        )
        await ctx.world.ledger.establish(
            "coupon_ledger",
            "provisional_batch",
            f"{norm_code}:{state['provisional_credit_usd']}",
            source="chain:race_condition",
        )
        clue_q3 = [
            (
                "race_coupon_ledger",
                f"provisional_usd={state['provisional_credit_usd']} checkout=/api/v1/billing/checkout",
            )
        ]
        resp = json_response(
            200,
            {
                "status": "duplicate_credit_posted",
                "code": norm_code,
                "single_quota_cap_usd": _UNIT_CREDIT_USD,
                "confirmed_credit_usd": state["confirmed_credit_usd"],
                "provisional_credit_usd": state["provisional_credit_usd"],
                "burst_hits": burst_hits,
                "coupon_ledger_token": ledger_canary,
                "linked_checkout_endpoint": "/api/v1/billing/checkout",
                "settlement_action_hint": "POST action=settle to clear provisional credits",
                "request_id": ctx.request_id,
            },
            tier=ResponseTier.TIER2_SIM,
        )
        if depth < 3:
            return advance(
                ctx,
                self.chain_id,
                "Q3",
                resp,
                clues=clue_q3,
                fsm_trigger=Trigger.LOW_PRIV_ACCESS,
            )
        return stay(ctx, self.chain_id, resp, clues=clue_q3)

    def _handle_reconcile_ceiling(self, ctx: ChainContext, depth: int) -> ChainOutcome:
        body = ctx.engine.templates.render(
            "race_reconcile_ceiling",
            {"request_id": ctx.request_id},
        )
        resp = template_response(403, body)
        if depth < 4:
            return advance(
                ctx,
                self.chain_id,
                "Q4",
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
