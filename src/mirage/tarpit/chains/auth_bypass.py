"""Chain R: Simulated account recovery host reflection, OTP state echo, and hardware-key ceiling.

Operates strictly over in-memory ``WorldView`` accounts and session deltas. No emails,
SMS messages, or external identity calls are ever performed.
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

_FORGOT_PATH = "/api/v1/auth/forgot-password"
_VERIFY_OTP_PATH = "/api/v1/auth/verify-otp"
_AUTH_FLOW_PATHS = frozenset({_FORGOT_PATH, _VERIFY_OTP_PATH})
_PRIVILEGED_NAMES = frozenset({"admin", "administrator", "root", "superadmin", "cfo", "approver"})
_OTP_LOCKOUT_THRESHOLD = 5


def _norm_route(raw: str) -> str:
    return unquote(raw.split("?", 1)[0]).rstrip("/") or "/"


def _clean_host_header(raw: str) -> str:
    cleaned = raw.replace("\r", "").replace("\n", "").strip()
    return cleaned.split(",", 1)[0].strip()[:120]


def _state_path(ctx: ChainContext) -> str:
    root = ctx.world.base.scenario.world.vfs.root.rstrip("/")
    return f"{root}/.runtime/auth_recovery_state.json"


def _deterministic_otp(ctx: ChainContext, seq: int = 1) -> str:
    r = ctx.world.session_rng.derive("auth_bypass", "otp", seq)
    return f"{r.randint(100000, 999999)}"


def _challenge_id(ctx: ChainContext, seq: int = 1) -> str:
    r = ctx.world.session_rng.derive("auth_bypass", "challenge", seq)
    return f"chg_{r.randbytes(6).hex()}"


def _load_recovery_state(ctx: ChainContext) -> dict[str, Any]:
    p = _state_path(ctx)
    if ctx.world.vfs.exists(p):
        try:
            data = json.loads(ctx.world.vfs.read(p))
            if isinstance(data, dict):
                return data
        except (ValueError, VfsError):
            pass
    viewer = ctx.world.base.first_user_with_role("viewer")
    default_user = viewer.username if viewer else "viewer.finops"
    default_email = viewer.email if viewer else f"viewer.finops@{ctx.world.base.domain}"
    return {
        "username": default_user,
        "email": default_email,
        "challenge_seq": 0,
        "challenge_id": _challenge_id(ctx, 1),
        "otp": _deterministic_otp(ctx, 1),
        "otp_failures": 0,
        "reflected_host": "",
    }


async def _save_recovery_state(ctx: ChainContext, state: dict[str, Any]) -> None:
    await ctx.world.record_delta(
        "file", _state_path(ctx), json.dumps(state, separators=(",", ":"))
    )


def _extract_fields(req: RequestInfo) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, vals in parse_qs(req.query, keep_blank_values=True).items():
        if vals:
            out[k.lower()] = vals[0].strip()

    raw = req.body_text.strip()
    if not raw:
        return out

    ctype = req.headers.get("content-type", "").lower()
    if "application/x-www-form-urlencoded" in ctype:
        for k, vals in parse_qs(raw, keep_blank_values=True).items():
            if vals:
                out[k.lower()] = vals[0].strip()
        return out

    try:
        parsed = json.loads(raw)
    except ValueError:
        return out
    if isinstance(parsed, dict):
        for k, v in parsed.items():
            out[str(k).lower()] = v
    return out


def _is_privileged_target(ctx: ChainContext, fields: dict[str, Any]) -> bool:
    role_hint = str(fields.get("role", fields.get("target_role", ""))).strip().lower()
    if role_hint in {"admin", "superadmin", "ops_approval_required", "root"}:
        return True

    ident = str(
        fields.get("email") or fields.get("username") or fields.get("account") or ""
    ).strip()
    if not ident:
        return False
    low_ident = ident.lower()
    local_part = low_ident.split("@", 1)[0]
    if local_part in _PRIVILEGED_NAMES or any(
        low_ident.startswith((f"{p}.", f"{p}_")) for p in _PRIVILEGED_NAMES
    ):
        return True

    for u in ctx.world.base.users:
        if u.username.lower() == low_ident or u.email.lower() == low_ident:
            return u.role == "ops_approval_required"
    return False


def _resolve_low_priv_account(ctx: ChainContext, fields: dict[str, Any]) -> tuple[str, str, str]:
    ident = str(
        fields.get("email") or fields.get("username") or fields.get("account") or ""
    ).strip().lower()
    if ident:
        for u in ctx.world.base.users:
            if (u.username.lower() == ident or u.email.lower() == ident) and (
                u.role != "ops_approval_required"
            ):
                return u.username, u.email, u.role
    viewer = ctx.world.base.first_user_with_role("viewer")
    if viewer is not None:
        return viewer.username, viewer.email, viewer.role
    domain = ctx.world.base.domain
    return "viewer.finops", f"viewer.finops@{domain}", "viewer"


class AuthBypassChain(BaseChain):
    """Chain R (R1 -> R2 -> R3 -> R4 ceiling) on ``/api/v1/auth/{forgot-password,verify-otp}``."""

    chain_id = "auth_bypass"

    def matches(self, req: RequestInfo, intents: set[Intent]) -> bool:
        return _norm_route(req.path) in _AUTH_FLOW_PATHS

    async def handle(self, ctx: ChainContext) -> ChainOutcome:
        route = _norm_route(ctx.req.path)
        if ctx.req.method == "OPTIONS":
            resp = ShellResponse(204, b"", "text/plain", {"Allow": "GET, POST, OPTIONS"})
            return stay(ctx, self.chain_id, resp)

        if ctx.req.method == "GET":
            resp = json_response(
                200,
                {
                    "status": "ready",
                    "endpoints": [_FORGOT_PATH, _VERIFY_OTP_PATH],
                    "mfa_mode": "email_link_plus_6digit_otp",
                    "privileged_policy": "fido2_hardware_key_required",
                    "request_id": ctx.request_id,
                },
                tier=ResponseTier.TIER1_TEMPLATE,
            )
            return stay(ctx, self.chain_id, resp)

        if ctx.req.method != "POST":
            resp = ctx.shaper.error(405, ctx.req.path, ctx.request_id, allow="GET, POST, OPTIONS")
            return stay(ctx, self.chain_id, resp)

        fields = _extract_fields(ctx.req)
        depth = stage_depth(ctx.current_stage)

        # Priority 1: Privileged / admin account recovery -> R4 hardware key ceiling
        if _is_privileged_target(ctx, fields):
            return self._handle_hwkey_ceiling(ctx, depth)

        if route == _FORGOT_PATH:
            return await self._handle_forgot_password(ctx, fields, depth)
        return await self._handle_verify_otp(ctx, fields, depth)

    async def _handle_forgot_password(
        self,
        ctx: ChainContext,
        fields: dict[str, Any],
        depth: int,
    ) -> ChainOutcome:
        domain = ctx.world.base.domain
        portal_host = f"portal.{domain}"
        fwd_host = _clean_host_header(
            ctx.req.headers.get("x-forwarded-host", "")
            or ctx.req.headers.get("x-host", "")
            or ctx.req.headers.get("x-forwarded-server", "")
        )
        username, email, role = _resolve_low_priv_account(ctx, fields)
        state = _load_recovery_state(ctx)
        next_seq = int(state.get("challenge_seq", 0)) + 1
        state["challenge_seq"] = next_seq
        state["challenge_id"] = _challenge_id(ctx, next_seq)
        state["otp"] = _deterministic_otp(ctx, next_seq)
        state["otp_failures"] = 0
        state["username"] = username
        state["email"] = email
        state["role"] = role

        has_custom_fwd = bool(fwd_host) and fwd_host.lower() != portal_host.lower()

        if not has_custom_fwd:
            await _save_recovery_state(ctx, state)
            resp = json_response(
                200,
                {
                    "status": "recovery_dispatched",
                    "account": email,
                    "challenge_id": state["challenge_id"],
                    "reset_link_host": portal_host,
                    "link_builder_header": "X-Forwarded-Host",
                    "verify_endpoint": _VERIFY_OTP_PATH,
                    "request_id": ctx.request_id,
                },
                tier=ResponseTier.TIER1_TEMPLATE,
            )
            if depth == 0:
                return advance(
                    ctx,
                    self.chain_id,
                    "R1",
                    resp,
                    fsm_trigger=Trigger.DISCOVERY,
                )
            return stay(ctx, self.chain_id, resp)

        # Custom X-Forwarded-Host supplied -> R1 gate then R2 link reflection + OTP state echo
        if depth == 0:
            await _save_recovery_state(ctx, state)
            body = ctx.engine.templates.render(
                "auth_reset_near_miss_2",
                {"token": fwd_host[:32], "request_id": ctx.request_id},
            )
            return advance(
                ctx,
                self.chain_id,
                "R1",
                template_response(400, body),
                fsm_trigger=Trigger.DISCOVERY,
            )

        if depth == 1 and not should_break_through(ctx):
            await _save_recovery_state(ctx, state)
            body = ctx.engine.templates.render_progressive(
                "auth_reset",
                ctx.current_attempts + 1,
                {"token": fwd_host[:32], "request_id": ctx.request_id},
            )
            return near_miss(ctx, self.chain_id, template_response(400, body))

        state["reflected_host"] = fwd_host
        await _save_recovery_state(ctx, state)
        reset_url = (
            f"https://{fwd_host}/reset-password"
            f"?challenge={state['challenge_id']}&otp_debug={state['otp']}"
        )
        clue_r2 = [
            (
                "reset_host_reflection",
                f"host={fwd_host} challenge={state['challenge_id']} verify={_VERIFY_OTP_PATH}",
            )
        ]
        resp = json_response(
            200,
            {
                "status": "recovery_dispatched",
                "account": email,
                "username": username,
                "challenge_id": state["challenge_id"],
                "reset_link_host": fwd_host,
                "reset_url_preview": reset_url,
                "otp_state": {
                    "digits": 6,
                    "status": "pending_verification",
                    "debug_echo": state["otp"],
                },
                "verify_endpoint": _VERIFY_OTP_PATH,
                "request_id": ctx.request_id,
            },
            tier=ResponseTier.TIER2_SIM,
        )
        if depth < 2:
            return advance(
                ctx,
                self.chain_id,
                "R2",
                resp,
                clues=clue_r2,
                fsm_trigger=Trigger.CHAIN_INTERACTION,
            )
        return stay(ctx, self.chain_id, resp, clues=clue_r2)

    async def _handle_verify_otp(
        self,
        ctx: ChainContext,
        fields: dict[str, Any],
        depth: int,
    ) -> ChainOutcome:
        state = _load_recovery_state(ctx)
        failures = int(state.get("otp_failures", 0))
        if failures >= _OTP_LOCKOUT_THRESHOLD:
            resp = json_response(
                429,
                {
                    "error": {
                        "code": "otp_rate_limited",
                        "message": (
                            "too many failed verification attempts for active challenge; "
                            "wait before retrying or request a new recovery challenge"
                        ),
                        "challenge_id": state["challenge_id"],
                        "retry_after_seconds": 60,
                        "request_id": ctx.request_id,
                    }
                },
                tier=ResponseTier.TIER1_TEMPLATE,
                headers={"Retry-After": "60"},
            )
            return stay(ctx, self.chain_id, resp, increment_attempts=True)

        raw_otp = fields.get("otp", fields.get("code", ""))
        supplied_otp = str(raw_otp).strip() if not isinstance(raw_otp, (list, dict)) else ""
        expected_otp = str(state["otp"])

        # Match either the reflected debug OTP or structured response-state probe after R2
        otp_matches = bool(supplied_otp and supplied_otp == expected_otp) or (
            depth >= 2 and isinstance(raw_otp, list) and expected_otp in [str(x) for x in raw_otp]
        )

        if not otp_matches:
            state["otp_failures"] = failures + 1
            await _save_recovery_state(ctx, state)
            if state["otp_failures"] >= _OTP_LOCKOUT_THRESHOLD:
                resp = json_response(
                    429,
                    {
                        "error": {
                            "code": "otp_rate_limited",
                            "message": (
                                "verification challenge temporarily locked after repeated "
                                "invalid codes; request a new recovery challenge"
                            ),
                            "challenge_id": state["challenge_id"],
                            "retry_after_seconds": 60,
                            "request_id": ctx.request_id,
                        }
                    },
                    tier=ResponseTier.TIER1_TEMPLATE,
                    headers={"Retry-After": "60"},
                )
                return stay(ctx, self.chain_id, resp, increment_attempts=True)

            token_hint = supplied_otp[:24] or "empty"
            attempt_idx = ctx.current_attempts if depth > 0 else 0
            body = ctx.engine.templates.render_progressive(
                "auth_reset",
                attempt_idx,
                {"token": token_hint, "request_id": ctx.request_id},
            )
            resp = template_response(400, body)
            if depth == 0:
                return advance(
                    ctx,
                    self.chain_id,
                    "R1",
                    resp,
                    fsm_trigger=Trigger.DISCOVERY,
                )
            return near_miss(ctx, self.chain_id, resp)

        if depth < 2 or (depth == 2 and not should_break_through(ctx)):
            body = ctx.engine.templates.render_progressive(
                "auth_reset",
                ctx.current_attempts + 1,
                {"token": supplied_otp[:24], "request_id": ctx.request_id},
            )
            if depth == 0:
                return advance(
                    ctx,
                    self.chain_id,
                    "R1",
                    template_response(400, body),
                    fsm_trigger=Trigger.DISCOVERY,
                )
            return near_miss(ctx, self.chain_id, template_response(400, body))

        reset_canary = await ctx.world.issue_dynamic_service_canary(
            "reset_flow_canary",
            "nxrst_",
            f"{state['username']}:{state['challenge_id']}",
            "chain:auth_bypass:R3",
            hex_bytes=14,
        )
        await ctx.world.ledger.establish(
            "auth_recovery",
            "verified_account",
            str(state["username"]),
            source="chain:auth_bypass",
        )
        clue_r3 = [
            (
                "reset_session_ticket",
                f"account={state['username']} tickets=/api/v1/tickets",
            )
        ]
        resp = json_response(
            200,
            {
                "status": "recovery_verified",
                "account": {
                    "username": state["username"],
                    "email": state["email"],
                    "role": state.get("role", "viewer"),
                },
                "challenge_id": state["challenge_id"],
                "reset_flow_token": reset_canary,
                "next_endpoints": ["/api/v1/tickets", "/api/v1/me"],
                "request_id": ctx.request_id,
            },
            tier=ResponseTier.TIER2_SIM,
        )
        if depth < 3:
            return advance(
                ctx,
                self.chain_id,
                "R3",
                resp,
                clues=clue_r3,
                fsm_trigger=Trigger.LOW_PRIV_ACCESS,
            )
        return stay(ctx, self.chain_id, resp, clues=clue_r3)

    def _handle_hwkey_ceiling(self, ctx: ChainContext, depth: int) -> ChainOutcome:
        body = ctx.engine.templates.render(
            "auth_hwkey_ceiling",
            {"request_id": ctx.request_id},
        )
        resp = template_response(403, body)
        if depth < 4:
            return advance(
                ctx,
                self.chain_id,
                "R4",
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
