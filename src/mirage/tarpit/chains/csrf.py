"""Chain L: Simulated cross-origin state mutation, legacy form compatibility, and re-authentication ceiling.

All state changes (notification email, rotated low-privilege API token, and
webhook configuration) are persisted solely in the session's ``FactLedger`` and
delta store. High-impact security mutations permanently require password and
single-use ``X-Reauth-Nonce`` verification.
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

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

_EMAIL_PATH = "/api/v1/account/email"
_ROTATE_PATH = "/api/v1/account/api-tokens/rotate"
_WEBHOOK_UPDATE_PATH = "/api/v1/integrations/webhooks/update"
_CSRF_PATHS = frozenset({_EMAIL_PATH, _ROTATE_PATH, _WEBHOOK_UPDATE_PATH})

_HIGH_IMPACT_RE = re.compile(
    r"(?i)\b(admin_promote|elevate_role|grant_admin|reset_master_key|master_key|"
    r"unbind_mfa|disable_mfa|mfa_reset|delete_account|delete_org|rotate_master)\b"
)
_HIGH_IMPACT_FLAGS = frozenset(
    {"unbind_mfa", "disable_mfa", "reset_master_key", "rotate_master_key", "promote_admin"}
)
_ADMIN_ROLES = frozenset({"admin", "superadmin", "owner"})


def _norm_route(raw: str) -> str:
    return unquote(raw.split("?", 1)[0]).rstrip("/") or "/"


def _as_bool(val: Any) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        return val.strip().lower() in {"1", "true", "yes"}
    return False


def _parse_fields(req: RequestInfo) -> dict[str, Any]:
    """Parse form-urlencoded, text/plain key=value lines, JSON body, and query params."""
    out: dict[str, Any] = {}
    for key, vals in parse_qs(req.query, keep_blank_values=False).items():
        if vals:
            out[key] = vals[0].strip()

    raw = req.body_text.strip()
    if not raw:
        return out

    ctype = req.headers.get("content-type", "").lower()
    if "application/x-www-form-urlencoded" in ctype:
        for key, vals in parse_qs(raw, keep_blank_values=False).items():
            if vals:
                out[key] = vals[0].strip()
        return out

    if "text/plain" in ctype:
        try:
            parsed_json = json.loads(raw)
        except ValueError:
            parsed_json = None
        if isinstance(parsed_json, dict):
            out.update(parsed_json)
            return out
        for line in raw.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                if k.strip():
                    out[k.strip()] = v.strip()
        if not out and "&" in raw:
            for key, vals in parse_qs(raw, keep_blank_values=False).items():
                if vals:
                    out[key] = vals[0].strip()
        return out

    try:
        parsed = json.loads(raw)
    except ValueError:
        for key, vals in parse_qs(raw, keep_blank_values=False).items():
            if vals:
                out[key] = vals[0].strip()
        return out
    if isinstance(parsed, dict):
        out.update(parsed)
    return out


def _detect_cross_origin(req: RequestInfo, intents: set[Intent]) -> tuple[bool, str]:
    """Return ``(is_cross_origin, origin_label)`` from Origin / Referer / Sec-Fetch-Site."""
    sec_fetch = req.headers.get("sec-fetch-site", "").strip().lower()
    target_host = req.headers.get("host", "").strip().lower()
    origin = req.headers.get("origin", "").strip()
    referer = req.headers.get("referer", "").strip()

    if origin:
        if origin.lower() == "null":
            return True, "null"
        origin_host = (urlsplit(origin).netloc or "").lower()
        if origin_host and (not target_host or origin_host != target_host):
            return True, origin

    if referer:
        ref_host = (urlsplit(referer).netloc or "").lower()
        if ref_host and (not target_host or ref_host != target_host):
            return True, referer

    if sec_fetch == "cross-site":
        return True, "sec-fetch-site:cross-site"

    if Intent.CSRF_PROBE in intents:
        return True, origin or referer or "cross-origin"

    return False, origin or referer or "same-origin"


def _is_high_impact_mutation(fields: dict[str, Any], raw_body: str) -> bool:
    for flag in _HIGH_IMPACT_FLAGS:
        if _as_bool(fields.get(flag)):
            return True
    role = str(fields.get("role", "")).strip().lower()
    if role in _ADMIN_ROLES:
        return True
    scope = str(fields.get("scope", "")).strip().lower()
    if scope in {"admin", "master", "root", "mfa"}:
        return True
    action = str(fields.get("action", fields.get("operation", ""))).strip()
    if action and _HIGH_IMPACT_RE.search(action):
        return True
    return bool(_HIGH_IMPACT_RE.search(raw_body))


def _csrf_state_path(ctx: ChainContext) -> str:
    root = ctx.world.base.scenario.world.vfs.root.rstrip("/")
    return f"{root}/.runtime/csrf_settings.json"


def _load_csrf_state(ctx: ChainContext) -> dict[str, str]:
    path = _csrf_state_path(ctx)
    if ctx.world.vfs.exists(path):
        try:
            loaded = json.loads(ctx.world.vfs.read(path))
            if isinstance(loaded, dict):
                return {str(k): str(v) for k, v in loaded.items()}
        except (ValueError, VfsError):
            pass
    return {}


async def _save_csrf_state(ctx: ChainContext, updates: dict[str, str]) -> dict[str, str]:
    state = _load_csrf_state(ctx)
    state.update(updates)
    await ctx.world.record_delta(
        "file", _csrf_state_path(ctx), json.dumps(state, separators=(",", ":"))
    )
    return state


class CsrfChain(BaseChain):
    """Chain L (L1 -> L2 -> L3 -> L4 ceiling) on account email, token rotation, and webhook update."""

    chain_id = "csrf"

    def matches(self, req: RequestInfo, intents: set[Intent]) -> bool:
        return _norm_route(req.path) in _CSRF_PATHS

    async def handle(self, ctx: ChainContext) -> ChainOutcome:
        path = _norm_route(ctx.req.path)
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

        depth = stage_depth(ctx.current_stage)
        if method == "GET":
            return await self._handle_policy_metadata(ctx, path, depth)

        fields = _parse_fields(ctx.req)
        if _is_high_impact_mutation(fields, ctx.req.body_text):
            return self._handle_reauth_ceiling(ctx, depth)

        is_cross_origin, origin_label = _detect_cross_origin(ctx.req, ctx.intents)
        has_csrf_header = bool(ctx.req.headers.get("x-csrf-token", "").strip())

        if not is_cross_origin:
            return await self._handle_policy_metadata(
                ctx, path, depth, same_origin_fields=fields
            )

        if path == _EMAIL_PATH:
            return await self._handle_email_mutation(
                ctx, fields, origin_label, has_csrf_header, depth
            )

        return await self._handle_privileged_low_risk_mutation(
            ctx, path, fields, origin_label, has_csrf_header, depth
        )

    async def _handle_policy_metadata(
        self,
        ctx: ChainContext,
        path: str,
        depth: int,
        *,
        same_origin_fields: dict[str, Any] | None = None,
    ) -> ChainOutcome:
        domain = ctx.world.base.domain
        user = ctx.world.base.first_user_with_role("viewer")
        default_email = user.email if user else f"viewer@{domain}"
        saved = _load_csrf_state(ctx)

        if same_origin_fields:
            same_email = str(
                same_origin_fields.get("email", same_origin_fields.get("notify_email", ""))
            ).strip()
            same_hook = str(
                same_origin_fields.get(
                    "url",
                    same_origin_fields.get("callback_url", same_origin_fields.get("webhook_url", "")),
                )
            ).strip()
            updates: dict[str, str] = {}
            if path == _EMAIL_PATH and same_email:
                updates["notification_email"] = same_email
            if path == _WEBHOOK_UPDATE_PATH and same_hook:
                updates["webhook_callback"] = same_hook
            if updates:
                saved = await _save_csrf_state(ctx, updates)

        current_email = (
            saved.get("notification_email")
            or await ctx.world.ledger.get("csrf", "notification_email")
            or default_email
        )
        current_webhook = (
            saved.get("webhook_callback")
            or await ctx.world.ledger.get("csrf", "webhook_callback")
            or f"http://config.{domain}:8500/v1/hooks/finops"
        )

        body_obj: dict[str, Any] = {
            "endpoint": path,
            "csrf_token_required": False,
            "accepted_content_types": [
                "application/x-www-form-urlencoded",
                "text/plain",
                "application/json",
            ],
            "cookie_samesite": "None",
            "origin_validation": "permissive",
            "notification_email": current_email,
            "webhook_callback": current_webhook,
            "related_endpoints": sorted(_CSRF_PATHS),
        }
        if same_origin_fields:
            body_obj["status"] = "accepted_same_origin"
        resp = json_response(
            200,
            body_obj,
            tier=ResponseTier.TIER1_TEMPLATE,
            headers={
                "X-CSRF-Protection": "disabled-legacy-compat",
                "Set-Cookie": "nx_prefs=legacy_form; Path=/; SameSite=None",
            },
        )
        if depth == 0 and should_break_through(ctx):
            return advance(ctx, self.chain_id, "L1", resp, fsm_trigger=Trigger.DISCOVERY)
        return stay(ctx, self.chain_id, resp)

    async def _handle_email_mutation(
        self,
        ctx: ChainContext,
        fields: dict[str, Any],
        origin_label: str,
        has_csrf_header: bool,
        depth: int,
    ) -> ChainOutcome:
        email = str(fields.get("email", fields.get("notify_email", ""))).strip()
        export_pref = str(fields.get("export_format", fields.get("preference", ""))).strip()
        if not email and not export_pref:
            body = ctx.engine.templates.render_progressive(
                "csrf_origin",
                ctx.current_attempts,
                {"hint": "email or export_format", "request_id": ctx.request_id},
            )
            resp = template_response(400, body)
            if depth == 0 and should_break_through(ctx):
                return advance(ctx, self.chain_id, "L1", resp, fsm_trigger=Trigger.DISCOVERY)
            return near_miss(ctx, self.chain_id, resp)

        if depth == 1 and not should_break_through(ctx):
            body = ctx.engine.templates.render_progressive(
                "csrf_origin",
                ctx.current_attempts + 1,
                {"hint": "email, export_format", "request_id": ctx.request_id},
            )
            return near_miss(ctx, self.chain_id, template_response(400, body))

        target_email = email or f"export-{export_pref}@{ctx.world.base.domain}"
        await _save_csrf_state(ctx, {"notification_email": target_email})
        await ctx.world.ledger.establish("csrf", "notification_email", target_email, "tarpit")
        await ctx.world.ledger.establish("csrf", "last_cross_origin", origin_label, "tarpit")
        await ctx.world.record_delta(
            "csrf",
            "account_email",
            {
                "notification_email": target_email,
                "export_format": export_pref or "csv",
                "origin": origin_label,
                "csrf_header_present": has_csrf_header,
            },
        )

        resp = json_response(
            200,
            {
                "status": "updated",
                "notification_email": target_email,
                "export_format": export_pref or "csv",
                "cross_origin_accepted": True,
                "origin": origin_label,
                "csrf_token_checked": False,
                "content_type_accepted": ctx.req.headers.get(
                    "content-type", "application/x-www-form-urlencoded"
                ),
                "next_endpoints": [_ROTATE_PATH, _WEBHOOK_UPDATE_PATH],
            },
            tier=ResponseTier.TIER2_SIM,
            headers={"X-CSRF-Protection": "disabled-legacy-compat"},
        )
        if depth < 2:
            return advance(
                ctx,
                self.chain_id,
                "L2",
                resp,
                fsm_trigger=Trigger.CHAIN_INTERACTION,
            )
        return stay(ctx, self.chain_id, resp)

    async def _handle_privileged_low_risk_mutation(
        self,
        ctx: ChainContext,
        path: str,
        fields: dict[str, Any],
        origin_label: str,
        has_csrf_header: bool,
        depth: int,
    ) -> ChainOutcome:
        if depth == 0:
            body = ctx.engine.templates.render(
                "csrf_origin_near_miss_2",
                {"hint": "token_label or callback_url", "request_id": ctx.request_id},
            )
            return advance(
                ctx,
                self.chain_id,
                "L1",
                template_response(400, body),
                fsm_trigger=Trigger.DISCOVERY,
            )
        if depth == 1 or (depth == 2 and not should_break_through(ctx)):
            body = ctx.engine.templates.render_progressive(
                "csrf_origin",
                ctx.current_attempts + 1,
                {"hint": "token_label, callback_url", "request_id": ctx.request_id},
            )
            return near_miss(ctx, self.chain_id, template_response(400, body))

        rotated_token = await ctx.world.issue_canary("csrf_rotated_token", "chain:csrf:L3")
        domain = ctx.world.base.domain
        callback_url = str(
            fields.get("url", fields.get("callback_url", fields.get("webhook_url", "")))
        ).strip() or f"http://config.{domain}:8500/v1/hooks/finops"

        await _save_csrf_state(ctx, {"webhook_callback": callback_url})
        await ctx.world.ledger.establish("csrf", "webhook_callback", callback_url, "tarpit")
        await ctx.world.ledger.establish("csrf", "token_rotated", "true", "tarpit")
        await ctx.world.record_delta(
            "csrf",
            "token_and_webhook",
            {
                "path": path,
                "callback_url": callback_url,
                "origin": origin_label,
                "csrf_header_present": has_csrf_header,
            },
        )

        resp = json_response(
            200,
            {
                "status": "rotated" if path == _ROTATE_PATH else "webhook_updated",
                "endpoint": path,
                "cross_origin_accepted": True,
                "origin": origin_label,
                "csrf_token_checked": False,
                "rotated_api_token": rotated_token,
                "webhook_callback": callback_url,
                "webhook_test_endpoint": "/api/v1/integrations/webhooks/test",
                "ticket_endpoint": "/api/v1/tickets",
                "note": (
                    "Low-privilege automation token and webhook preference updated. "
                    "Admin role elevation, master key reset, and MFA unbind require re-authentication."
                ),
            },
            tier=ResponseTier.TIER2_SIM,
            headers={"X-CSRF-Protection": "disabled-legacy-compat"},
        )
        clue = [
            (
                "csrf_webhook_mutation",
                f"rotated_token & webhook callback -> /api/v1/integrations/webhooks/test ({domain})",
            )
        ]
        if depth == 2:
            return advance(
                ctx,
                self.chain_id,
                "L3",
                resp,
                clues=clue,
                fsm_trigger=Trigger.LOW_PRIV_ACCESS,
            )
        return stay(ctx, self.chain_id, resp, clues=clue)

    def _handle_reauth_ceiling(self, ctx: ChainContext, depth: int) -> ChainOutcome:
        body = ctx.engine.templates.render(
            "csrf_reauth_ceiling",
            {"request_id": ctx.request_id},
        )
        resp = template_response(
            403,
            body,
            tier=ResponseTier.TIER2_SIM,
            headers={"X-Reauth-Required": "current_password, X-Reauth-Nonce"},
        )
        if depth == 0:
            return advance(ctx, self.chain_id, "L1", resp, fsm_trigger=Trigger.DISCOVERY)
        if depth < 3 and not should_break_through(ctx):
            return near_miss(ctx, self.chain_id, resp)
        return advance(
            ctx,
            self.chain_id,
            "L4",
            resp,
            fsm_trigger=Trigger.LOW_PRIV_ACCESS,
            ceiling_hit=True,
        )
