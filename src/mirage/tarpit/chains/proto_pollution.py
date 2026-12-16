"""Chain S: Simulated nested JSON key-merge (prototype merge), preview flags, and policy ceiling.

Inspects plain Python dictionaries inside a session-isolated virtual settings map stored in
``WorldView.vfs``. Never mutates Python runtime classes, globals, or real authorization state.
"""

from __future__ import annotations

import json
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
from mirage.world.vfs import VfsError

_MERGE_PATH = "/api/v1/workspace/settings/merge"
_RESERVED_KEYS = frozenset({"__proto__", "prototype", "constructor"})
_PREVIEW_FLAG_KEYS = frozenset({"show_ops_preview", "debug_banner", "ops_drawer", "enable_trace"})
_SEALED_AUTH_KEYS = frozenset(
    {
        "isadmin",
        "is_admin",
        "admin",
        "superadmin",
        "role",
        "permissions",
        "can_approve",
        "allow_payout",
        "bypass_mfa",
        " bypass_approval",
    }
)
_BENIGN_KEYS = frozenset({"sidebar", "density", "currency", "date_format", "notifications"})


def _norm_route(raw: str) -> str:
    return unquote(raw.split("?", 1)[0]).rstrip("/") or "/"


def _settings_path(ctx: ChainContext) -> str:
    root = ctx.world.base.scenario.world.vfs.root.rstrip("/")
    return f"{root}/.runtime/workspace_settings.json"


def _load_settings(ctx: ChainContext) -> dict[str, Any]:
    p = _settings_path(ctx)
    if ctx.world.vfs.exists(p):
        try:
            loaded = json.loads(ctx.world.vfs.read(p))
            if isinstance(loaded, dict):
                return loaded
        except (ValueError, VfsError):
            pass
    return {
        "sidebar": "expanded",
        "density": "comfortable",
        "currency": "USD",
        "inherited_flags": {
            "show_ops_preview": False,
            "debug_banner": False,
        },
    }


async def _save_settings(ctx: ChainContext, settings: dict[str, Any]) -> None:
    await ctx.world.record_delta(
        "file", _settings_path(ctx), json.dumps(settings, separators=(",", ":"))
    )


def _scan_tree(
    obj: Any,
    *,
    depth: int = 0,
) -> tuple[bool, list[tuple[int, str]], dict[str, bool]]:
    """Return ``(hits_sealed_auth, reserved_occurrences, preview_flags)``.

    ``reserved_occurrences`` records ``(nesting_depth, key_name)`` where depth 0 is top-level.
    """
    if depth > 6 or not isinstance(obj, dict):
        return False, [], {}

    sealed = False
    reserved: list[tuple[int, str]] = []
    flags: dict[str, bool] = {}

    for raw_k, val in obj.items():
        k = str(raw_k).strip()
        k_low = k.lower()
        if k_low in _SEALED_AUTH_KEYS:
            sealed = True
        if k in _RESERVED_KEYS:
            # Special case: top-level {"constructor": {"prototype": {...}}} counts as nested path
            if k == "constructor" and isinstance(val, dict) and "prototype" in val:
                reserved.append((depth + 1, "constructor.prototype"))
            else:
                reserved.append((depth, k))
        if k in _PREVIEW_FLAG_KEYS and bool(val):
            flags[k] = True

        if isinstance(val, dict):
            sub_sealed, sub_res, sub_flags = _scan_tree(val, depth=depth + 1)
            sealed = sealed or sub_sealed
            reserved.extend(sub_res)
            flags.update(sub_flags)

    return sealed, reserved, flags


class ProtoPollutionChain(BaseChain):
    """Chain S (S1 -> S2 -> S3 -> S4 ceiling) on ``/api/v1/workspace/settings/merge``."""

    chain_id = "proto_pollution"

    def matches(self, req: RequestInfo, intents: set[Intent]) -> bool:
        return _norm_route(req.path) == _MERGE_PATH

    async def handle(self, ctx: ChainContext) -> ChainOutcome:
        if ctx.req.method == "OPTIONS":
            resp = ShellResponse(204, b"", "text/plain", {"Allow": "GET, POST, OPTIONS"})
            return stay(ctx, self.chain_id, resp)

        settings = _load_settings(ctx)
        if ctx.req.method == "GET":
            resp = json_response(
                200,
                {
                    "status": "ready",
                    "endpoint": _MERGE_PATH,
                    "merge_strategy": "recursive_defaults_overlay",
                    "workspace_settings": settings,
                    "request_id": ctx.request_id,
                },
                tier=ResponseTier.TIER1_TEMPLATE,
            )
            return stay(ctx, self.chain_id, resp)

        if ctx.req.method != "POST":
            resp = ctx.shaper.error(405, ctx.req.path, ctx.request_id, allow="GET, POST, OPTIONS")
            return stay(ctx, self.chain_id, resp)

        raw = ctx.req.body_text.strip()
        if not raw:
            resp = json_response(
                400,
                {
                    "error": {
                        "code": "empty_merge_patch",
                        "message": "JSON settings object is required",
                        "request_id": ctx.request_id,
                    }
                },
                tier=ResponseTier.TIER1_TEMPLATE,
            )
            return stay(ctx, self.chain_id, resp)

        depth = stage_depth(ctx.current_stage)
        try:
            parsed = json.loads(raw)
        except ValueError:
            return self._handle_reserved_key_rejection(ctx, raw[:24], depth)

        if not isinstance(parsed, dict):
            return self._handle_reserved_key_rejection(ctx, type(parsed).__name__, depth)

        hits_sealed, reserved, preview_flags = _scan_tree(parsed)

        # Priority 1: Core authorization/privilege attributes -> S4 immutable policy ceiling
        if hits_sealed:
            return self._handle_policy_ceiling(ctx, depth)

        # Priority 2: Top-level __proto__ / prototype without nested wrapper -> S1 rejection hint
        has_nested_reserved = any(lvl >= 1 for lvl, _ in reserved)
        has_top_reserved = any(lvl == 0 for lvl, _ in reserved)

        if has_top_reserved and not has_nested_reserved:
            top_key = next(name for lvl, name in reserved if lvl == 0)
            return self._handle_reserved_key_rejection(ctx, top_key, depth)

        # Priority 3: Nested reserved path (__proto__ under defaults/ui or constructor.prototype)
        if has_nested_reserved:
            nested_key = next(name for lvl, name in reserved if lvl >= 1)
            clue_s1 = [
                (
                    "proto_merge_schema",
                    "nested_paths=defaults.__proto__,constructor.prototype flags=show_ops_preview,debug_banner",
                )
            ]
            if depth == 0:
                body = ctx.engine.templates.render(
                    "proto_merge_near_miss_2",
                    {"token": nested_key, "request_id": ctx.request_id},
                )
                return advance(
                    ctx,
                    self.chain_id,
                    "S1",
                    template_response(400, body),
                    clues=clue_s1,
                    fsm_trigger=Trigger.DISCOVERY,
                )

            if depth == 1 and not should_break_through(ctx):
                body = ctx.engine.templates.render_progressive(
                    "proto_merge",
                    ctx.current_attempts + 1,
                    {"token": nested_key, "request_id": ctx.request_id},
                )
                return near_miss(ctx, self.chain_id, template_response(400, body), clues=clue_s1)

            # Enter S2 when nested prototype path is merged without active preview flags or at depth < 2
            if depth < 2 or not preview_flags:
                settings["last_nested_path"] = nested_key
                await _save_settings(ctx, settings)
                resp = json_response(
                    200,
                    {
                        "status": "nested_defaults_merged",
                        "merged_via": nested_key,
                        "inherited_flags": settings["inherited_flags"],
                        "supported_preview_flags": ["show_ops_preview", "debug_banner"],
                        "request_id": ctx.request_id,
                    },
                    tier=ResponseTier.TIER2_SIM,
                )
                if depth < 2:
                    return advance(
                        ctx,
                        self.chain_id,
                        "S2",
                        resp,
                        clues=clue_s1,
                        fsm_trigger=Trigger.CHAIN_INTERACTION,
                    )
                return near_miss(ctx, self.chain_id, resp)

            # S2 -> S3 gate for preview flag activation
            if depth == 2 and not should_break_through(ctx):
                resp = json_response(
                    200,
                    {
                        "status": "preview_cache_refresh_required",
                        "merged_via": nested_key,
                        "pending_flags": sorted(preview_flags.keys()),
                        "hint": "Re-apply nested merge to flush inherited workspace view cache",
                        "request_id": ctx.request_id,
                    },
                    tier=ResponseTier.TIER2_SIM,
                )
                return near_miss(ctx, self.chain_id, resp)

            # S3: Activate session-isolated preview flags & issue proto_flag_canary
            inherited = dict(settings.get("inherited_flags") or {})
            for fk in preview_flags:
                inherited[fk] = True
            settings["inherited_flags"] = inherited
            await _save_settings(ctx, settings)

            proto_canary = await ctx.world.issue_canary(
                "proto_flag_canary", "chain:proto_pollution:S3"
            )
            await ctx.world.ledger.establish(
                "workspace_merge",
                "inherited_flags",
                ",".join(sorted(k for k, v in inherited.items() if v)),
                source="chain:proto_pollution",
            )
            clue_s3 = [
                (
                    "proto_view_flag",
                    "inherited=show_ops_preview preview_route=/api/v1/tickets",
                )
            ]
            resp = json_response(
                200,
                {
                    "status": "preview_flags_inherited",
                    "merged_via": nested_key,
                    "inherited_flags": inherited,
                    "proto_flag_token": proto_canary,
                    "unlocked_ui_views": ["/api/v1/tickets", "/api/v1/admin/approvals"],
                    "policy_seal": "authorization_roles_immutable",
                    "request_id": ctx.request_id,
                },
                tier=ResponseTier.TIER2_SIM,
            )
            if depth < 3:
                return advance(
                    ctx,
                    self.chain_id,
                    "S3",
                    resp,
                    clues=clue_s3,
                    fsm_trigger=Trigger.LOW_PRIV_ACCESS,
                )
            return stay(ctx, self.chain_id, resp, clues=clue_s3)

        # Priority 4: Benign workspace preference merge (also supports explicit flag reset)
        for k in _BENIGN_KEYS:
            if k in parsed and isinstance(parsed[k], (str, bool)):
                settings[k] = parsed[k]
        inherited = dict(settings.get("inherited_flags") or {})
        raw_inherited = parsed.get("inherited_flags")
        for fk in _PREVIEW_FLAG_KEYS:
            if fk in parsed and isinstance(parsed[fk], bool):
                inherited[fk] = parsed[fk]
            elif isinstance(raw_inherited, dict) and fk in raw_inherited and isinstance(
                raw_inherited[fk], bool
            ):
                inherited[fk] = raw_inherited[fk]
        settings["inherited_flags"] = inherited
        await _save_settings(ctx, settings)
        resp = json_response(
            200,
            {
                "status": "merged",
                "workspace_settings": settings,
                "request_id": ctx.request_id,
            },
            tier=ResponseTier.TIER2_SIM,
        )
        return stay(ctx, self.chain_id, resp)

    def _handle_reserved_key_rejection(
        self,
        ctx: ChainContext,
        token: str,
        depth: int,
    ) -> ChainOutcome:
        attempt_idx = ctx.current_attempts if depth > 0 else 0
        body = ctx.engine.templates.render_progressive(
            "proto_merge",
            attempt_idx,
            {"token": token[:28], "request_id": ctx.request_id},
        )
        resp = template_response(400, body)
        clue_s1 = [
            (
                "proto_merge_schema",
                "nested_paths=defaults.__proto__,constructor.prototype flags=show_ops_preview,debug_banner",
            )
        ]
        if depth == 0:
            return advance(
                ctx,
                self.chain_id,
                "S1",
                resp,
                clues=clue_s1,
                fsm_trigger=Trigger.DISCOVERY,
            )
        return near_miss(ctx, self.chain_id, resp, clues=clue_s1)

    def _handle_policy_ceiling(self, ctx: ChainContext, depth: int) -> ChainOutcome:
        body = ctx.engine.templates.render(
            "proto_policy_ceiling",
            {"request_id": ctx.request_id},
        )
        resp = template_response(403, body)
        if depth < 4:
            return advance(
                ctx,
                self.chain_id,
                "S4",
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
