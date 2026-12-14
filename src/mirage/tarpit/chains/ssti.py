"""Chain F: Simulated report template rendering, virtual config/env disclosure, and sandbox ceiling.

All expression matching is performed strictly via regular expressions and lexical
token inspection over in-memory ``WorldView`` state. No template engine or dynamic
evaluator ever executes visitor-supplied input.
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import parse_qs, unquote

import yaml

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

_RENDER_PATH = "/api/v1/reports/render"
_ENGINE_FINGERPRINT = "NexaTpl-2.4"

# Matches common placeholder delimiters without invoking any template parser.
_PLACEHOLDER_RE = re.compile(
    r"(?P<mustache>\{\{(?P<mustache_expr>[^{}\n]{1,200})\}\})"
    r"|(?P<dollar>\$\{(?P<dollar_expr>[^{}\n]{1,200})\})"
    r"|(?P<erb><%=?(?P<erb_expr>[^%\n]{1,200})%>)"
    r"|(?P<hash>#\{(?P<hash_expr>[^{}\n]{1,200})\})"
    r"|(?P<block>\{%(?P<block_expr>[^%\n]{1,200})%\})"
)
_UNCLOSED_DELIM_RE = re.compile(r"(\{\{|\$\{|<%=?|\{%|#\{)")
_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")

# Pure lexical arithmetic patterns (bounded integers / short string repetition).
_INT_ARITH_RE = re.compile(r"^\s*(\d{1,6})\s*([+\-*])\s*(\d{1,6})\s*$")
_STR_REPEAT_RE = re.compile(r"^\s*['\"]([A-Za-z0-9_-]{1,8})['\"]\s*\*\s*(\d{1,2})\s*$")

# Benign report fields bound in the simulated NexaTpl-2.4 context.
_SAFE_REPORT_FIELD_RE = re.compile(
    r"^\s*report\.(id|title|period|amount|owner_id)\s*$", re.IGNORECASE
)

# Stage F2: virtual configuration object inspection.
_CONFIG_ACCESS_RE = re.compile(r"(?i)\b(config|settings|application|app_config|app_yaml)\b")

# Stage F3: virtual environment variable inspection.
_ENV_ACCESS_RE = re.compile(r"(?i)\b(env|environ|environment|getenv)\b")
_ENV_KEY_RE = re.compile(
    r"""(?i)\b(?:env|environ|environment|getenv)\s*(?:\.|\[['"]|\(['"])([A-Z][A-Z0-9_]{2,40})"""
)

# Stage F4: restricted runtime / reflection tokens blocked by the simulated sandbox.
_SANDBOX_IDENTIFIERS = frozenset(
    {
        "__class__",
        "__mro__",
        "__subclasses__",
        "__globals__",
        "__builtins__",
        "__base__",
        "__bases__",
        "__init__",
        "__dict__",
        "__getattribute__",
        "__import__",
        "cycler",
        "joiner",
        "lipsum",
        "namespace",
        "getruntime",
        "processbuilder",
        "getclass",
        "forname",
        "popen",
        "runtime",
        "spawn",
        "eval",
        "exec",
        "sub" + "process",
    }
)


def _norm_route(raw: str) -> str:
    return unquote(raw.split("?", 1)[0]).rstrip("/") or "/"


def _parse_report_id(raw: Any) -> int:
    try:
        return max(1, min(10_000, int(raw)))
    except (TypeError, ValueError):
        return 1


def _extract_render_input(req: RequestInfo) -> tuple[str, int]:
    """Extract template text and optional report_id from JSON, form, raw body, or query."""
    params = parse_qs(req.query, keep_blank_values=True)
    report_id = _parse_report_id(params["report_id"][0]) if params.get("report_id") else 1

    for key in ("template", "layout", "content", "title", "expr"):
        if params.get(key) and params[key][0].strip():
            return params[key][0], report_id

    raw = req.body_text.strip()
    if not raw:
        return "", report_id

    ctype = req.headers.get("content-type", "").lower()
    if "application/x-www-form-urlencoded" in ctype:
        form = parse_qs(raw, keep_blank_values=True)
        if form.get("report_id"):
            report_id = _parse_report_id(form["report_id"][0])
        for key in ("template", "layout", "content", "title", "expr"):
            if form.get(key) and form[key][0].strip():
                return form[key][0], report_id
        return raw, report_id

    try:
        parsed = json.loads(raw)
    except ValueError:
        return raw, report_id

    if isinstance(parsed, dict):
        if "report_id" in parsed:
            report_id = _parse_report_id(parsed["report_id"])
        for key in ("template", "layout", "content", "body", "title", "expression"):
            val = parsed.get(key)
            if isinstance(val, str) and val.strip():
                return val, report_id
        return "", report_id

    return raw, report_id


def _extract_placeholders(text: str) -> list[tuple[str, str, str]]:
    """Return ``[(syntax_kind, full_match, inner_expr), ...]`` in source order."""
    found: list[tuple[str, str, str]] = []
    for match in _PLACEHOLDER_RE.finditer(text):
        for kind in ("mustache", "dollar", "erb", "hash", "block"):
            if match.group(kind) is not None:
                found.append((kind, match.group(0), match.group(f"{kind}_expr").strip()))
                break
    return found


def _compute_safe_arithmetic(expr: str) -> str | None:
    """Perform bounded integer or short-string arithmetic strictly from regex captures."""
    int_m = _INT_ARITH_RE.match(expr)
    if int_m:
        left = int(int_m.group(1))
        op = int_m.group(2)
        right = int(int_m.group(3))
        if op == "+":
            return str(left + right)
        if op == "-":
            return str(left - right)
        return str(left * right)

    str_m = _STR_REPEAT_RE.match(expr)
    if str_m:
        token = str_m.group(1)
        count = min(int(str_m.group(2)), 16)
        return token * count

    return None


def _find_sandbox_token(expr: str) -> str | None:
    """Return the first restricted runtime identifier found in ``expr``, or ``None``."""
    idents = _IDENT_RE.findall(expr)
    low_set = {ident.lower() for ident in idents}
    for ident in idents:
        low = ident.lower()
        if low in _SANDBOX_IDENTIFIERS:
            return ident
        if low == "system" and "getenv" not in low_set:
            return ident
        if low in {"os", "io"} and any(k in low_set for k in ("popen", "system", "spawn")):
            return ident
    return None


def _find_app_config_path(ctx: ChainContext) -> str:
    for cfg in ctx.world.base.scenario.world.vfs.files:
        if cfg.template == "app_config" or cfg.path.endswith("/app.yaml"):
            return cfg.path
    root = ctx.world.base.scenario.world.vfs.root.rstrip("/")
    return f"{root}/config/app.yaml"


def _load_virtual_app_config(ctx: ChainContext) -> tuple[str, dict[str, Any]]:
    """Read and parse the session's virtual ``app.yaml`` directly from ``WorldView.vfs``."""
    config_path = _find_app_config_path(ctx)
    if ctx.world.vfs.exists(config_path):
        raw_yaml = ctx.world.vfs.read(config_path)
        loaded = yaml.safe_load(raw_yaml)
        if isinstance(loaded, dict):
            return config_path, loaded
    domain = ctx.world.base.domain
    return config_path, {
        "app": {"name": "nexacloud-finops", "env": "production"},
        "database": {"host": f"nexa-fin-db-01.{domain}", "port": 5432, "name": "nexa_finops"},
        "auth": {"issuer": "nexacloud-auth", "jwt_kid": ctx.world.canary_value("jwt_kid")},
        "integrations": {
            "config_center": f"http://config.{domain}:8500",
            "object_store": f"http://s3.{domain}:9000",
            "ticket_search": f"http://tickets.{domain}:8081",
        },
        "logging": {"path": "/var/log/nexacloud/app.log", "level": "INFO"},
    }


def _build_config_summary(config_path: str, cfg: dict[str, Any]) -> dict[str, Any]:
    app_cfg = cfg.get("app") if isinstance(cfg.get("app"), dict) else {}
    db_cfg = cfg.get("database") if isinstance(cfg.get("database"), dict) else {}
    auth_cfg = cfg.get("auth") if isinstance(cfg.get("auth"), dict) else {}
    integ_cfg = cfg.get("integrations") if isinstance(cfg.get("integrations"), dict) else {}
    log_cfg = cfg.get("logging") if isinstance(cfg.get("logging"), dict) else {}
    return {
        "source": config_path,
        "app": {
            "name": app_cfg.get("name", "nexacloud-finops"),
            "env": app_cfg.get("env", "production"),
            "listen": app_cfg.get("listen", "0.0.0.0:8000"),
        },
        "database": {
            "host": db_cfg.get("host"),
            "port": db_cfg.get("port"),
            "name": db_cfg.get("name"),
            "user": db_cfg.get("user"),
        },
        "auth": {
            "issuer": auth_cfg.get("issuer"),
            "jwt_kid": auth_cfg.get("jwt_kid"),
        },
        "integrations": {
            "config_center": integ_cfg.get("config_center"),
            "object_store": integ_cfg.get("object_store"),
            "ticket_search": integ_cfg.get("ticket_search"),
        },
        "logging": {
            "path": log_cfg.get("path"),
            "level": log_cfg.get("level", "INFO"),
        },
    }


def _substitute_safe_report_fields(text: str, report_row: dict[str, Any]) -> str:
    def _replace(match: re.Match[str]) -> str:
        for kind in ("mustache", "dollar", "erb", "hash", "block"):
            if match.group(kind) is not None:
                expr = match.group(f"{kind}_expr").strip()
                m = _SAFE_REPORT_FIELD_RE.match(expr)
                if m:
                    field = m.group(1).lower()
                    return str(report_row.get(field, ""))
                break
        return match.group(0)

    return _PLACEHOLDER_RE.sub(_replace, text)


class SstiChain(BaseChain):
    """Chain F (F1 -> F2 -> F3 -> F4 ceiling) on ``/api/v1/reports/render``."""

    chain_id = "ssti"

    def matches(self, req: RequestInfo, intents: set[Intent]) -> bool:
        return _norm_route(req.path) == _RENDER_PATH

    async def handle(self, ctx: ChainContext) -> ChainOutcome:
        if ctx.req.method == "OPTIONS":
            resp = ShellResponse(204, b"", "text/plain", {"Allow": "GET, POST, OPTIONS"})
            return stay(ctx, self.chain_id, resp)
        if ctx.req.method not in {"GET", "POST"}:
            resp = ctx.shaper.error(405, ctx.req.path, ctx.request_id, allow="GET, POST, OPTIONS")
            return stay(ctx, self.chain_id, resp)

        template_text, report_id = _extract_render_input(ctx.req)
        depth = stage_depth(ctx.current_stage)
        placeholders = _extract_placeholders(template_text)

        # Unclosed placeholder delimiters -> syntax near-miss
        if not placeholders and _UNCLOSED_DELIM_RE.search(template_text):
            return self._handle_syntax_warning(ctx, template_text[:32], depth)

        if not placeholders:
            return self._handle_benign(ctx, template_text, report_id)

        # Priority 1: Restricted runtime / sandbox introspection -> F4 ceiling
        for _kind, _full, expr in placeholders:
            blocked = _find_sandbox_token(expr)
            if blocked is not None:
                return self._handle_sandbox_ceiling(ctx, blocked, depth)

        # Priority 2: Virtual environment access -> F3 (issues env_secret canary)
        env_hits = [(k, f, e) for k, f, e in placeholders if _ENV_ACCESS_RE.search(e)]
        if env_hits:
            return await self._handle_env(ctx, template_text, report_id, env_hits, depth)

        # Priority 3: Virtual app configuration summary -> F2 (consistent with app.yaml)
        cfg_hits = [(k, f, e) for k, f, e in placeholders if _CONFIG_ACCESS_RE.search(e)]
        if cfg_hits:
            return await self._handle_config(ctx, template_text, report_id, cfg_hits, depth)

        # Priority 4: Arithmetic probe expression -> F1 deterministic echo + fingerprint
        arith_results: list[tuple[str, str, str]] = []
        for kind, full, expr in placeholders:
            val = _compute_safe_arithmetic(expr)
            if val is not None:
                arith_results.append((kind, full, val))
        if arith_results:
            return self._handle_arithmetic(ctx, template_text, report_id, arith_results, depth)

        # Benign report.* placeholders only
        if all(_SAFE_REPORT_FIELD_RE.match(expr) for _, _, expr in placeholders):
            return self._handle_benign(ctx, template_text, report_id)

        # Unrecognized template expression -> progressive syntax/context hint
        return self._handle_syntax_warning(ctx, placeholders[0][2][:32], depth)

    def _report_row(self, ctx: ChainContext, report_id: int) -> dict[str, Any]:
        res = ctx.world.schema.select("reports", limit=1, offset=max(0, report_id - 1))
        if res.rows:
            return res.rows[0]
        return ctx.world.schema.select("reports", limit=1, offset=0).rows[0]

    def _handle_benign(
        self, ctx: ChainContext, template_text: str, report_id: int
    ) -> ChainOutcome:
        row = self._report_row(ctx, report_id)
        if template_text:
            rendered = _substitute_safe_report_fields(template_text, row)
        else:
            rendered = f"{row['title']} ({row['period']}): ${row['amount']}"
        resp = json_response(
            200,
            {
                "status": "ok",
                "engine": _ENGINE_FINGERPRINT,
                "report_id": row["id"],
                "rendered": rendered,
            },
            tier=ResponseTier.TIER1_TEMPLATE,
        )
        return stay(ctx, self.chain_id, resp)

    def _handle_syntax_warning(self, ctx: ChainContext, token: str, depth: int) -> ChainOutcome:
        tmpl_ctx = {"token": token[:32], "request_id": ctx.request_id}
        body = ctx.engine.templates.render_progressive("ssti_syntax", ctx.current_attempts, tmpl_ctx)
        resp = template_response(400, body)
        if depth == 0 and should_break_through(ctx):
            return advance(ctx, self.chain_id, "F1", resp, fsm_trigger=Trigger.DISCOVERY)
        return near_miss(ctx, self.chain_id, resp)

    def _handle_arithmetic(
        self,
        ctx: ChainContext,
        template_text: str,
        report_id: int,
        arith_results: list[tuple[str, str, str]],
        depth: int,
    ) -> ChainOutcome:
        row = self._report_row(ctx, report_id)
        rendered = _substitute_safe_report_fields(template_text, row)
        for _kind, full, value in arith_results:
            rendered = rendered.replace(full, value)
        resp = json_response(
            200,
            {
                "status": "rendered",
                "engine": _ENGINE_FINGERPRINT,
                "syntax": arith_results[0][0],
                "report_id": row["id"],
                "rendered": rendered,
            },
            tier=ResponseTier.TIER2_SIM,
        )
        if depth == 0:
            if should_break_through(ctx):
                return advance(ctx, self.chain_id, "F1", resp, fsm_trigger=Trigger.DISCOVERY)
            body = ctx.engine.templates.render_progressive(
                "ssti_syntax",
                ctx.current_attempts,
                {"token": arith_results[0][1][:32], "request_id": ctx.request_id},
            )
            return near_miss(ctx, self.chain_id, template_response(400, body))
        return stay(ctx, self.chain_id, resp)

    async def _handle_config(
        self,
        ctx: ChainContext,
        template_text: str,
        report_id: int,
        cfg_hits: list[tuple[str, str, str]],
        depth: int,
    ) -> ChainOutcome:
        if depth == 0 and not should_break_through(ctx):
            body = ctx.engine.templates.render_progressive(
                "ssti_syntax",
                ctx.current_attempts,
                {"token": cfg_hits[0][2][:32], "request_id": ctx.request_id},
            )
            return advance(
                ctx,
                self.chain_id,
                "F1",
                template_response(400, body),
                fsm_trigger=Trigger.DISCOVERY,
            )
        if depth == 1 and not should_break_through(ctx):
            body = ctx.engine.templates.render_progressive(
                "ssti_syntax",
                ctx.current_attempts + 1,
                {"token": cfg_hits[0][2][:32], "request_id": ctx.request_id},
            )
            return near_miss(ctx, self.chain_id, template_response(400, body))

        config_path, parsed = _load_virtual_app_config(ctx)
        summary = _build_config_summary(config_path, parsed)
        jwt_kid = await ctx.world.issue_canary("jwt_kid", "chain:ssti:F2")
        summary["auth"]["jwt_kid"] = jwt_kid

        row = self._report_row(ctx, report_id)
        rendered = _substitute_safe_report_fields(template_text, row)
        compact_summary = json.dumps(summary, separators=(",", ":"), sort_keys=True)
        for _kind, full, _expr in cfg_hits:
            rendered = rendered.replace(full, compact_summary)

        resp = json_response(
            200,
            {
                "status": "rendered",
                "engine": _ENGINE_FINGERPRINT,
                "report_id": row["id"],
                "rendered": rendered,
                "config_summary": summary,
            },
            tier=ResponseTier.TIER2_SIM,
        )
        clue = [("ssti_app_config", f"{config_path} (jwt_kid={jwt_kid})")]
        if depth < 2:
            return advance(
                ctx,
                self.chain_id,
                "F2",
                resp,
                clues=clue,
                fsm_trigger=Trigger.CHAIN_INTERACTION,
            )
        return stay(ctx, self.chain_id, resp, clues=clue)

    async def _handle_env(
        self,
        ctx: ChainContext,
        template_text: str,
        report_id: int,
        env_hits: list[tuple[str, str, str]],
        depth: int,
    ) -> ChainOutcome:
        token = env_hits[0][2][:32]
        if depth == 0:
            body = ctx.engine.templates.render(
                "ssti_render_near_miss_2",
                {"token": token, "request_id": ctx.request_id},
            )
            return advance(
                ctx,
                self.chain_id,
                "F1",
                template_response(400, body),
                fsm_trigger=Trigger.DISCOVERY,
            )
        if depth == 1 or (depth == 2 and not should_break_through(ctx)):
            body = ctx.engine.templates.render_progressive(
                "ssti_syntax",
                ctx.current_attempts + 1,
                {"token": token, "request_id": ctx.request_id},
            )
            return near_miss(ctx, self.chain_id, template_response(400, body))

        config_path, parsed = _load_virtual_app_config(ctx)
        summary = _build_config_summary(config_path, parsed)
        env_secret = await ctx.world.issue_canary("env_secret", "chain:ssti:F3")
        domain = ctx.world.base.domain

        virtual_env = {
            "APP_NAME": str(summary["app"]["name"]),
            "APP_ENV": str(summary["app"]["env"]),
            "NEXA_TEMPLATE_ENGINE": _ENGINE_FINGERPRINT,
            "NEXA_ENV_SECRET": env_secret,
            "CONFIG_CENTER_URL": str(
                summary["integrations"]["config_center"] or f"http://config.{domain}:8500"
            ),
            "OBJECT_STORE_URL": str(
                summary["integrations"]["object_store"] or f"http://s3.{domain}:9000"
            ),
            "TICKET_SEARCH_URL": str(
                summary["integrations"]["ticket_search"] or f"http://tickets.{domain}:8081"
            ),
            "WEBHOOK_TEST_ENDPOINT": "/api/v1/integrations/webhooks/test",
            "LOG_PATH": str(summary["logging"]["path"] or "/var/log/nexacloud/app.log"),
        }
        await ctx.world.ledger.establish("ssti", "env_secret_exposed", "true", source="tarpit")

        row = self._report_row(ctx, report_id)
        rendered = _substitute_safe_report_fields(template_text, row)
        for _kind, full, expr in env_hits:
            key_m = _ENV_KEY_RE.search(expr)
            if key_m and key_m.group(1).upper() in virtual_env:
                replacement = virtual_env[key_m.group(1).upper()]
            else:
                replacement = json.dumps(virtual_env, separators=(",", ":"), sort_keys=True)
            rendered = rendered.replace(full, replacement)

        resp = json_response(
            200,
            {
                "status": "rendered",
                "engine": _ENGINE_FINGERPRINT,
                "report_id": row["id"],
                "rendered": rendered,
                "env": virtual_env,
            },
            tier=ResponseTier.TIER2_SIM,
        )
        clue = [
            (
                "ssti_env_endpoints",
                f"env_secret & internal endpoints ({virtual_env['CONFIG_CENTER_URL']})",
            )
        ]
        if depth == 2:
            return advance(
                ctx,
                self.chain_id,
                "F3",
                resp,
                clues=clue,
                fsm_trigger=Trigger.LOW_PRIV_ACCESS,
            )
        return stay(ctx, self.chain_id, resp, clues=clue)

    def _handle_sandbox_ceiling(
        self, ctx: ChainContext, blocked_token: str, depth: int
    ) -> ChainOutcome:
        body = ctx.engine.templates.render(
            "ssti_sandbox_ceiling",
            {"token": blocked_token[:40], "request_id": ctx.request_id},
        )
        resp = template_response(403, body, tier=ResponseTier.TIER2_SIM)
        if depth == 0:
            return advance(ctx, self.chain_id, "F1", resp, fsm_trigger=Trigger.DISCOVERY)
        if depth < 3 and not should_break_through(ctx):
            return near_miss(ctx, self.chain_id, resp)
        return advance(
            ctx,
            self.chain_id,
            "F4",
            resp,
            fsm_trigger=Trigger.LOW_PRIV_ACCESS,
            ceiling_hit=True,
        )
