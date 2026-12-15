"""Chain O: Simulated preference import structure validation, schema diffing, and allowlist ceiling.

All payload inspection uses pure prefix matching and standard JSON parsing over in-memory
``WorldView`` state. No binary object decoders, unsafe YAML loaders, or dynamic imports run.
"""

from __future__ import annotations

import base64
import binascii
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

_IMPORT_PATH = "/api/v1/preferences/import"
_MODEL_NAME = "UserPreferenceProfile"

_BENIGN_FIELDS = frozenset({"theme", "locale", "timezone", "compact_tables"})
_OVERRIDE_FIELDS = frozenset({"export_role", "flags"})
_TYPE_DISCRIMINATOR_KEYS = frozenset({"@type", "__type__", "$type", "_class", "class_name"})
_MODEL_HINT_KEYS = frozenset({"model", "schema"})

_ALLOWED_THEMES = frozenset({"system", "light", "dark", "high-contrast"})
_ALLOWED_LOCALES = frozenset({"en-US", "zh-CN", "ja-JP", "de-DE"})
_ALLOWED_EXPORT_ROLES = frozenset({"ops_readonly", "auditor", "billing_review"})

# Binary stream / custom tag / gadget constructor markers that always trip the O4 allowlist ceiling
_STREAM_HEADER_PREFIXES = ("rO0AB", "gASV", "ACED0005", "aced0005", "\xac\xed", "\x80\x04")
_TAGGED_YAML_RE = re.compile(r"(?:!![A-Za-z0-9_./:-]+|!<tag:[^>\s]+>)")
_PHP_OBJECT_RE = re.compile(r'(?:^|[\s"\'{])O:\d+:"([^"]+)"\s*:\s*\d+\s*:\s*\{')
_GADGET_KEYS = frozenset(
    {
        "__reduce__",
        "__reduce_ex__",
        "__setstate__",
        "__subclasses__",
        "__globals__",
        "__builtins__",
        "py/object",
        "py/reduce",
        "javaClass",
    }
)
_BLOCKED_CLASS_PREFIXES = (
    "java.",
    "javax.",
    "sun.",
    "com.sun.",
    "org.apache.",
    "org.springframework.",
    "os.",
    "sys.",
    "posix.",
    "builtins.",
)
_B64_CANDIDATE_RE = re.compile(r"^[A-Za-z0-9+/=_-]{12,}$")


def _norm_route(raw: str) -> str:
    return unquote(raw.split("?", 1)[0]).rstrip("/") or "/"


def _default_profile(ctx: ChainContext) -> dict[str, Any]:
    return {
        "model": _MODEL_NAME,
        "schema_version": "2026.4",
        "domain": ctx.world.base.domain,
        "theme": "system",
        "locale": "en-US",
        "timezone": "UTC",
        "compact_tables": False,
        "export_role": "viewer",
        "flags": {
            "ops_ticket_preview": False,
            "audit_digest": False,
        },
    }


def _active_profile(ctx: ChainContext) -> dict[str, Any]:
    base = _default_profile(ctx)
    saved = ctx.world.ledger.peek("preference_profile", "active")
    if saved:
        try:
            loaded = json.loads(saved)
            if isinstance(loaded, dict):
                base.update(loaded)
        except ValueError:
            pass
    return base


def _extract_raw_envelope(req: RequestInfo) -> str:
    """Extract raw preference import string from query, form, or request body."""
    params = parse_qs(req.query, keep_blank_values=True)
    for key in ("payload", "data", "profile", "preferences"):
        if params.get(key) and params[key][0].strip():
            return params[key][0].strip()

    raw = req.body_text.strip()
    if not raw:
        return ""

    ctype = req.headers.get("content-type", "").lower()
    if "application/x-www-form-urlencoded" in ctype:
        form = parse_qs(raw, keep_blank_values=True)
        for key in ("payload", "data", "profile", "preferences"):
            if form.get(key) and form[key][0].strip():
                return form[key][0].strip()
    return raw


def _try_unwrap_base64(raw: str) -> str | None:
    """If ``raw`` looks like a base64 token, decode to UTF-8 text safely (or latin-1 header)."""
    if not _B64_CANDIDATE_RE.match(raw) or raw.startswith(("{", "[")):
        return None
    padded = raw + "=" * (-len(raw) % 4)
    try:
        decoded_bytes = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (binascii.Error, ValueError):
        return None
    if not decoded_bytes:
        return None
    return decoded_bytes.decode("utf-8", errors="replace")


def _has_stream_or_custom_class_violation(raw: str, unwrapped: str | None) -> bool:
    """Return True if raw or base64-unwrapped text carries disallowed binary/class bindings."""
    for candidate in (raw, unwrapped or ""):
        if not candidate:
            continue
        stripped = candidate.lstrip()
        if any(stripped.startswith(prefix) for prefix in _STREAM_HEADER_PREFIXES):
            return True
        if "\xac\xed" in candidate[:8] or "\x80\x04\x95" in candidate[:8]:
            return True
        if _TAGGED_YAML_RE.search(candidate):
            return True
        for php_m in _PHP_OBJECT_RE.finditer(candidate):
            cls_name = php_m.group(1).strip()
            if cls_name != _MODEL_NAME:
                return True
    return False


def _inspect_dict_for_disallowed_types(obj: Any, depth: int = 0) -> bool:
    """Recursively scan parsed JSON structure for gadget keys or non-allowlisted class names."""
    if depth > 6:
        return True
    if isinstance(obj, dict):
        for k, v in obj.items():
            key_str = str(k)
            if key_str in _GADGET_KEYS:
                return True
            if key_str in _TYPE_DISCRIMINATOR_KEYS:
                cls_val = str(v).strip()
                if cls_val != _MODEL_NAME:
                    return True
            if isinstance(v, str) and any(
                v.strip().startswith(p) for p in _BLOCKED_CLASS_PREFIXES
            ):
                return True
            if _inspect_dict_for_disallowed_types(v, depth + 1):
                return True
    elif isinstance(obj, list):
        for item in obj[:32]:
            if _inspect_dict_for_disallowed_types(item, depth + 1):
                return True
    return False


def _has_valid_override(parsed: dict[str, Any]) -> bool:
    role_val = parsed.get("export_role")
    flags_val = parsed.get("flags")
    has_role = isinstance(role_val, str) and bool(role_val.strip()) and role_val.strip() != "viewer"
    has_flags = (isinstance(flags_val, dict) and any(bool(v) for v in flags_val.values())) or (
        isinstance(flags_val, list) and len(flags_val) > 0
    )
    return has_role or has_flags


class DeserializationChain(BaseChain):
    """Chain O (O1 -> O2 -> O3 -> O4 ceiling) on ``/api/v1/preferences/import``."""

    chain_id = "deserialization"

    def matches(self, req: RequestInfo, intents: set[Intent]) -> bool:
        return _norm_route(req.path) == _IMPORT_PATH

    async def handle(self, ctx: ChainContext) -> ChainOutcome:
        if ctx.req.method == "OPTIONS":
            resp = ShellResponse(204, b"", "text/plain", {"Allow": "GET, POST, OPTIONS"})
            return stay(ctx, self.chain_id, resp)

        if ctx.req.method == "GET":
            profile = _active_profile(ctx)
            resp = json_response(
                200,
                {
                    "status": "ready",
                    "endpoint": _IMPORT_PATH,
                    "accepted_format": "application/json",
                    "active_profile": {
                        "theme": profile["theme"],
                        "locale": profile["locale"],
                        "timezone": profile["timezone"],
                        "compact_tables": profile["compact_tables"],
                    },
                    "request_id": ctx.request_id,
                },
                tier=ResponseTier.TIER1_TEMPLATE,
            )
            return stay(ctx, self.chain_id, resp)

        if ctx.req.method != "POST":
            resp = ctx.shaper.error(405, ctx.req.path, ctx.request_id, allow="GET, POST, OPTIONS")
            return stay(ctx, self.chain_id, resp)

        raw = _extract_raw_envelope(ctx.req)
        if not raw:
            resp = json_response(
                400,
                {
                    "error": {
                        "code": "empty_preference_payload",
                        "message": "request body or 'payload' parameter is required",
                        "request_id": ctx.request_id,
                    }
                },
                tier=ResponseTier.TIER1_TEMPLATE,
            )
            return stay(ctx, self.chain_id, resp)

        depth = stage_depth(ctx.current_stage)
        unwrapped = _try_unwrap_base64(raw)

        # Priority 1: Stream headers, YAML tags, or non-allowlisted class names -> O4 ceiling
        if _has_stream_or_custom_class_violation(raw, unwrapped):
            return self._handle_allowlist_ceiling(ctx, depth)

        candidate_text = unwrapped if (unwrapped and unwrapped.lstrip().startswith("{")) else raw
        try:
            parsed = json.loads(candidate_text)
        except ValueError:
            return self._handle_format_error(ctx, raw[:24], depth)

        # Unwrap nested {"payload": "..."} envelope if outer JSON wraps an encoded string
        if (
            isinstance(parsed, dict)
            and set(parsed.keys()) <= {"payload", "format", "encoding"}
            and isinstance(parsed.get("payload"), str)
        ):
            inner_raw = parsed["payload"].strip()
            inner_unwrapped = _try_unwrap_base64(inner_raw)
            if _has_stream_or_custom_class_violation(inner_raw, inner_unwrapped):
                return self._handle_allowlist_ceiling(ctx, depth)
            inner_text = (
                inner_unwrapped
                if (inner_unwrapped and inner_unwrapped.lstrip().startswith("{"))
                else inner_raw
            )
            try:
                parsed = json.loads(inner_text)
            except ValueError:
                return self._handle_format_error(ctx, inner_raw[:24], depth)

        if not isinstance(parsed, dict):
            return self._handle_format_error(ctx, type(parsed).__name__, depth)

        # Priority 1b: Parsed JSON dict containing gadget keys or non-allowlisted @type/__type__
        if _inspect_dict_for_disallowed_types(parsed):
            return self._handle_allowlist_ceiling(ctx, depth)

        # Check privilege ceiling on export_role (e.g. admin/root/superadmin blocked by allowlist)
        raw_export_role = parsed.get("export_role")
        if isinstance(raw_export_role, str) and raw_export_role.strip().lower() in {
            "admin",
            "superadmin",
            "root",
            "system",
            "owner",
        }:
            return self._handle_allowlist_ceiling(ctx, depth)

        keys = set(parsed.keys())
        meaningful_keys = keys - _TYPE_DISCRIMINATOR_KEYS - _MODEL_HINT_KEYS
        has_discriminator = bool(keys & (_TYPE_DISCRIMINATOR_KEYS | _MODEL_HINT_KEYS))
        if "model" in parsed and str(parsed["model"]).strip() != _MODEL_NAME:
            return self._handle_allowlist_ceiling(ctx, depth)

        unknown_keys = sorted(meaningful_keys - _BENIGN_FIELDS - _OVERRIDE_FIELDS)
        has_type_mismatch = (
            ("export_role" in parsed and not isinstance(parsed["export_role"], str))
            or ("flags" in parsed and not isinstance(parsed["flags"], (dict, list)))
            or ("theme" in parsed and not isinstance(parsed["theme"], str))
            or ("locale" in parsed and not isinstance(parsed["locale"], str))
        )

        # Priority 2: Valid low-privilege preference override (export_role / flags) -> O3
        if not unknown_keys and not has_type_mismatch and _has_valid_override(parsed):
            return await self._handle_preference_override(ctx, parsed, depth)

        # Priority 3: Field mapping discrepancy, type mismatch, or explicit model probe -> O2
        if unknown_keys or has_type_mismatch or has_discriminator:
            return self._handle_schema_mapping_diff(
                ctx, parsed, unknown_keys, has_type_mismatch, depth
            )

        # Priority 4: Clean benign preference import (theme / locale / timezone / compact_tables)
        return await self._handle_benign_import(ctx, parsed)

    async def _handle_benign_import(
        self,
        ctx: ChainContext,
        parsed: dict[str, Any],
    ) -> ChainOutcome:
        profile = _active_profile(ctx)
        theme = str(parsed.get("theme", profile["theme"])).strip()
        locale = str(parsed.get("locale", profile["locale"])).strip()
        if theme in _ALLOWED_THEMES:
            profile["theme"] = theme
        if locale in _ALLOWED_LOCALES:
            profile["locale"] = locale
        if isinstance(parsed.get("timezone"), str) and parsed["timezone"].strip():
            profile["timezone"] = parsed["timezone"].strip()[:32]
        if isinstance(parsed.get("compact_tables"), bool):
            profile["compact_tables"] = parsed["compact_tables"]

        await ctx.world.record_delta("pref_benign", "theme_locale", f"{profile['theme']}:{profile['locale']}")
        resp = json_response(
            200,
            {
                "status": "imported",
                "applied": {
                    "theme": profile["theme"],
                    "locale": profile["locale"],
                    "timezone": profile["timezone"],
                    "compact_tables": profile["compact_tables"],
                },
                "request_id": ctx.request_id,
            },
            tier=ResponseTier.TIER2_SIM,
        )
        return stay(ctx, self.chain_id, resp)

    def _handle_format_error(
        self,
        ctx: ChainContext,
        token: str,
        depth: int,
    ) -> ChainOutcome:
        clean_token = token.strip() or "<eof>"
        body = ctx.engine.templates.render_progressive(
            "deser_format",
            ctx.current_attempts if depth > 0 else 0,
            {"token": clean_token[:28], "request_id": ctx.request_id},
        )
        resp = template_response(400, body)
        clue_o1 = [
            (
                "deser_model_schema",
                f"model={_MODEL_NAME} fields=theme,locale,export_role,flags",
            )
        ]
        if depth == 0:
            return advance(
                ctx,
                self.chain_id,
                "O1",
                resp,
                clues=clue_o1,
                fsm_trigger=Trigger.DISCOVERY,
            )
        return near_miss(ctx, self.chain_id, resp, clues=clue_o1)

    def _handle_schema_mapping_diff(
        self,
        ctx: ChainContext,
        parsed: dict[str, Any],
        unknown_keys: list[str],
        has_type_mismatch: bool,
        depth: int,
    ) -> ChainOutcome:
        hint_token = (
            unknown_keys[0]
            if unknown_keys
            else ("export_role" if has_type_mismatch else _MODEL_NAME)
        )
        clue_o1 = [
            (
                "deser_model_schema",
                f"model={_MODEL_NAME} fields=theme,locale,export_role,flags",
            )
        ]

        if depth == 0:
            body = ctx.engine.templates.render(
                "deser_format_near_miss_1",
                {"token": hint_token[:28], "request_id": ctx.request_id},
            )
            return advance(
                ctx,
                self.chain_id,
                "O1",
                template_response(400, body),
                clues=clue_o1,
                fsm_trigger=Trigger.DISCOVERY,
            )

        if depth == 1 and not should_break_through(ctx):
            body = ctx.engine.templates.render_progressive(
                "deser_format",
                ctx.current_attempts + 1,
                {"token": hint_token[:28], "request_id": ctx.request_id},
            )
            return near_miss(ctx, self.chain_id, template_response(400, body))

        profile = _active_profile(ctx)
        bound_preview = {
            k: parsed[k]
            for k in ("theme", "locale", "timezone", "compact_tables")
            if k in parsed and isinstance(parsed[k], (str, bool))
        }
        resp = json_response(
            200,
            {
                "status": "schema_mapping_diff",
                "model": _MODEL_NAME,
                "schema_version": "2026.4",
                "type_discriminator": "@type",
                "bound_fields": bound_preview,
                "unmapped_fields": unknown_keys,
                "type_mismatch": has_type_mismatch,
                "internal_schema": {
                    "theme": {"type": "string", "allowed": sorted(_ALLOWED_THEMES)},
                    "locale": {"type": "string", "allowed": sorted(_ALLOWED_LOCALES)},
                    "export_role": {
                        "type": "string",
                        "default": "viewer",
                        "allowed_overrides": sorted(_ALLOWED_EXPORT_ROLES),
                    },
                    "flags": {
                        "type": "object",
                        "supported_keys": ["ops_ticket_preview", "audit_digest"],
                    },
                },
                "current_defaults": {
                    "export_role": profile["export_role"],
                    "flags": profile["flags"],
                },
                "request_id": ctx.request_id,
            },
            tier=ResponseTier.TIER2_SIM,
        )
        if depth < 2:
            return advance(
                ctx,
                self.chain_id,
                "O2",
                resp,
                clues=clue_o1,
                fsm_trigger=Trigger.CHAIN_INTERACTION,
            )
        return stay(ctx, self.chain_id, resp)

    async def _handle_preference_override(
        self,
        ctx: ChainContext,
        parsed: dict[str, Any],
        depth: int,
    ) -> ChainOutcome:
        clue_o1 = [
            (
                "deser_model_schema",
                f"model={_MODEL_NAME} fields=theme,locale,export_role,flags",
            )
        ]
        if depth == 0:
            body = ctx.engine.templates.render(
                "deser_format_near_miss_2",
                {"token": "export_role", "request_id": ctx.request_id},
            )
            return advance(
                ctx,
                self.chain_id,
                "O1",
                template_response(400, body),
                clues=clue_o1,
                fsm_trigger=Trigger.DISCOVERY,
            )

        if depth == 1 or (depth == 2 and not should_break_through(ctx)):
            body = ctx.engine.templates.render_progressive(
                "deser_format",
                ctx.current_attempts + 1,
                {"token": "export_role", "request_id": ctx.request_id},
            )
            return near_miss(ctx, self.chain_id, template_response(400, body))

        requested_role = str(parsed.get("export_role", "ops_readonly")).strip().lower()
        effective_role = (
            requested_role if requested_role in _ALLOWED_EXPORT_ROLES else "ops_readonly"
        )
        raw_flags = parsed.get("flags")
        normalized_flags: dict[str, bool] = {
            "ops_ticket_preview": False,
            "audit_digest": False,
        }
        if isinstance(raw_flags, dict):
            for fk in ("ops_ticket_preview", "audit_digest"):
                if fk in raw_flags:
                    normalized_flags[fk] = bool(raw_flags[fk])
            if not any(normalized_flags.values()) and raw_flags:
                normalized_flags["ops_ticket_preview"] = True
        elif isinstance(raw_flags, list) and raw_flags:
            normalized_flags["ops_ticket_preview"] = True
            if "audit_digest" in [str(x) for x in raw_flags]:
                normalized_flags["audit_digest"] = True
        else:
            normalized_flags["ops_ticket_preview"] = True

        theme = str(parsed.get("theme", "dark")).strip()
        if theme not in _ALLOWED_THEMES:
            theme = "system"
        locale = str(parsed.get("locale", "en-US")).strip()
        if locale not in _ALLOWED_LOCALES:
            locale = "en-US"

        pref_canary = await ctx.world.issue_canary(
            "pref_state_canary", "chain:deserialization:O3"
        )
        applied_state = {
            "theme": theme,
            "locale": locale,
            "export_role": effective_role,
            "flags": normalized_flags,
            "pref_state_token": pref_canary,
        }
        serialized_state = json.dumps(applied_state, separators=(",", ":"))
        await ctx.world.record_delta("pref_override", "active", serialized_state)
        await ctx.world.ledger.establish(
            "preference_profile", "active", serialized_state, source="chain:deserialization"
        )

        clue_o3 = [
            (
                "deser_pref_override",
                f"{_MODEL_NAME}.export_role={effective_role} preview=/api/v1/tickets",
            )
        ]
        resp = json_response(
            200,
            {
                "status": "override_applied",
                "model": _MODEL_NAME,
                "effective_profile": applied_state,
                "pref_state_token": pref_canary,
                "preview_endpoints": ["/api/v1/tickets", "/api/v1/reports"],
                "note": (
                    "Session export preference updated; operational ticket API still "
                    "validates Bearer JWT role claims"
                ),
                "request_id": ctx.request_id,
            },
            tier=ResponseTier.TIER2_SIM,
        )
        if depth < 3:
            return advance(
                ctx,
                self.chain_id,
                "O3",
                resp,
                clues=clue_o3,
                fsm_trigger=Trigger.LOW_PRIV_ACCESS,
            )
        return stay(ctx, self.chain_id, resp, clues=clue_o3)

    def _handle_allowlist_ceiling(self, ctx: ChainContext, depth: int) -> ChainOutcome:
        body = ctx.engine.templates.render(
            "deser_whitelist_ceiling",
            {"request_id": ctx.request_id},
        )
        resp = template_response(403, body)
        if depth < 4:
            return advance(
                ctx,
                self.chain_id,
                "O4",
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
