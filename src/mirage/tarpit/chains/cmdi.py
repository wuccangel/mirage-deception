"""Chain M: Simulated ops diagnostics separator validation, virtual context readout, and sandbox ceiling.

All parameter parsing is strictly lexical over in-memory ``WorldView`` state.
No external utility, system call, or network request is ever invoked.
"""

from __future__ import annotations

import hashlib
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

_PING_PATH = "/api/v1/ops/diagnostics/ping"
_LOOKUP_PATH = "/api/v1/ops/diagnostics/lookup"
_DIAG_PATHS = frozenset({_PING_PATH, _LOOKUP_PATH})

_CLEAN_HOST_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_SUBEXPR_RE = re.compile(r"\$\(([^()\n]{1,120})\)")
_BACKTICK_RE = re.compile(r"`([^`\n]{1,120})`")
_SEPARATOR_SPLIT_RE = re.compile(r"(?:&&|\|\||[;|\n])")
_CLAUSE_TOKEN_RE = re.compile(r"^\s*([A-Za-z0-9_./-]+)(?:\s+(.*))?$")

_READONLY_VERBS = frozenset({"id", "whoami", "hostname", "uname", "pwd", "ls", "dir", "ps"})
_ENV_VERBS = frozenset({"env", "printenv", "set", "export"})
_RESTRICTED_VERBS = frozenset(
    {
        "curl",
        "wget",
        "nc",
        "ncat",
        "netcat",
        "chmod",
        "chown",
        "rm",
        "mv",
        "cp",
        "touch",
        "mkdir",
        "dd",
        "sudo",
        "su",
        "ssh",
        "scp",
        "crontab",
        "kill",
        "mount",
        "python",
        "python3",
        "perl",
        "ruby",
        "php",
        "bash",
        "sh",
        "dash",
        "zsh",
    }
)
_RESTRICTED_PATHS = ("/etc/shadow", "/root/", "/proc/1/environ", "/var/run/docker.sock")


def _norm_route(raw: str) -> str:
    return unquote(raw.split("?", 1)[0]).rstrip("/") or "/"


def _parse_count(raw: Any) -> int:
    try:
        return max(1, min(4, int(raw)))
    except (TypeError, ValueError):
        return 2


def _extract_diag_input(req: RequestInfo) -> tuple[str, int]:
    """Extract target host expression and optional probe count from query, form, or JSON."""
    params = parse_qs(req.query, keep_blank_values=True)
    count = _parse_count(params["count"][0]) if params.get("count") else 2
    for key in ("host", "target", "domain", "hostname", "address", "ip", "query"):
        if params.get(key) and params[key][0].strip():
            return params[key][0].strip(), count

    raw = req.body_text.strip()
    if not raw:
        return "", count

    ctype = req.headers.get("content-type", "").lower()
    if "application/x-www-form-urlencoded" in ctype:
        form = parse_qs(raw, keep_blank_values=True)
        if form.get("count"):
            count = _parse_count(form["count"][0])
        for key in ("host", "target", "domain", "hostname", "address", "ip", "query"):
            if form.get(key) and form[key][0].strip():
                return form[key][0].strip(), count
        return raw, count

    try:
        parsed = json.loads(raw)
    except ValueError:
        return raw, count

    if isinstance(parsed, dict):
        if "count" in parsed:
            count = _parse_count(parsed["count"])
        for key in ("host", "target", "domain", "hostname", "address", "ip", "query"):
            val = parsed.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip(), count
        return "", count

    return raw, count


def _extract_separator_clause(target: str) -> tuple[str, str, str] | None:
    """Split ``target`` into ``(base_host, sep_token, clause)`` if a separator is present."""
    sub_m = _SUBEXPR_RE.search(target)
    if sub_m:
        base = target[: sub_m.start()].strip() or "127.0.0.1"
        return base, "$(", sub_m.group(1).strip()

    bt_m = _BACKTICK_RE.search(target)
    if bt_m:
        base = target[: bt_m.start()].strip() or "127.0.0.1"
        return base, "`", bt_m.group(1).strip()

    sep_m = _SEPARATOR_SPLIT_RE.search(target)
    if sep_m:
        base = target[: sep_m.start()].strip() or "127.0.0.1"
        clause = target[sep_m.end() :].strip()
        return base, sep_m.group(0), clause

    return None


def _parse_clause(clause: str) -> tuple[str, str]:
    m = _CLAUSE_TOKEN_RE.match(clause)
    if not m:
        return "", ""
    verb = m.group(1).rsplit("/", 1)[-1].lower()
    arg = (m.group(2) or "").strip()
    return verb, arg


def _is_restricted_clause(clause: str, verb: str, arg: str) -> bool:
    low = clause.lower()
    if verb in _RESTRICTED_VERBS:
        return True
    if ">" in clause or ">>" in clause:
        return True
    if any(p in low for p in _RESTRICTED_PATHS):
        return True
    return verb == "cat" and any(p in arg.lower() for p in _RESTRICTED_PATHS)


def _is_env_clause(verb: str, arg: str) -> bool:
    if verb in _ENV_VERBS:
        return True
    low_arg = arg.lower()
    if verb == "cat" and any(k in low_arg for k in ("app.yaml", ".env", "/config/")):
        return True
    return verb == "echo" and any(
        k in arg.upper() for k in ("$DIAG", "$APP", "$CONFIG", "$OBJECT_STORE", "$API", "$DB")
    )


def _is_readonly_clause(verb: str, arg: str) -> bool:
    if verb in _READONLY_VERBS:
        return True
    low_arg = arg.lower()
    return verb == "cat" and any(
        k in low_arg for k in ("/etc/passwd", "/etc/hostname", "readme.txt")
    )


def _find_app_config_path(ctx: ChainContext) -> str:
    for cfg in ctx.world.base.scenario.world.vfs.files:
        if cfg.template == "app_config" or cfg.path.endswith("/app.yaml"):
            return cfg.path
    root = ctx.world.base.scenario.world.vfs.root.rstrip("/")
    return f"{root}/config/app.yaml"


def _load_virtual_app_config(ctx: ChainContext) -> tuple[str, dict[str, Any]]:
    config_path = _find_app_config_path(ctx)
    if ctx.world.vfs.exists(config_path):
        loaded = yaml.safe_load(ctx.world.vfs.read(config_path))
        if isinstance(loaded, dict):
            return config_path, loaded
    domain = ctx.world.base.domain
    return config_path, {
        "app": {"name": "nexacloud-finops", "env": "production"},
        "integrations": {
            "config_center": f"http://config.{domain}:8500",
            "object_store": f"http://s3.{domain}:9000",
            "ticket_search": f"http://tickets.{domain}:8081",
        },
        "logging": {"path": "/var/log/nexacloud/app.log"},
    }


def _simulated_ip(ctx: ChainContext, host: str) -> str:
    low = host.lower()
    if low in {"127.0.0.1", "localhost"}:
        return "127.0.0.1"
    for svc in ctx.world.base.scenario.world.services:
        if svc.host.lower() == low:
            digest = hashlib.sha256(f"{ctx.world.base.seed}:{low}".encode()).digest()
            return f"10.42.{digest[0] % 200 + 10}.{digest[1] % 200 + 10}"
    if low.endswith(f".{ctx.world.base.domain}") or low == ctx.world.base.domain:
        digest = hashlib.sha256(f"{ctx.world.base.seed}:{low}".encode()).digest()
        return f"10.42.1.{digest[0] % 200 + 20}"
    return "198.51.100.14"


def _simulate_base_probe(ctx: ChainContext, route: str, host: str, count: int) -> dict[str, Any]:
    clean_host = host if _CLEAN_HOST_RE.match(host) else "127.0.0.1"
    ip = _simulated_ip(ctx, clean_host)
    if route == _LOOKUP_PATH:
        lines = [
            "Server:\t\t10.42.0.2",
            "Address:\t10.42.0.2#53",
            "",
            f"Name:\t{clean_host}",
            f"Address: {ip}",
        ]
        return {
            "probe": "lookup",
            "target": clean_host,
            "resolved_ip": ip,
            "ttl": 60,
            "output": "\n".join(lines),
        }

    base_ms = 0.42 if ip == "127.0.0.1" else 1.85
    lines = [f"PING {clean_host} ({ip}) 56(84) bytes of data."]
    for seq in range(1, count + 1):
        rtt = round(base_ms + seq * 0.07, 2)
        lines.append(f"64 bytes from {ip}: icmp_seq={seq} ttl=64 time={rtt} ms")
    lines.append(f"--- {clean_host} ping statistics ---")
    lines.append(f"{count} packets transmitted, {count} received, 0% packet loss")
    return {
        "probe": "ping",
        "target": clean_host,
        "resolved_ip": ip,
        "packets": count,
        "output": "\n".join(lines),
    }


def _render_readonly_summary(ctx: ChainContext, verb: str, arg: str) -> str:
    domain = ctx.world.base.domain
    worker_host = f"ops-diag-01.{domain}"
    vfs_root = ctx.world.base.scenario.world.vfs.root.rstrip("/")

    if verb == "id":
        return "uid=1000(nexa) gid=1000(nexa) groups=1000(nexa),1010(ops-diag)"
    if verb == "whoami":
        return "nexa"
    if verb == "hostname":
        return worker_host
    if verb == "uname":
        return f"Linux {worker_host} 6.1.0-28-cloud-amd64 #1 SMP x86_64 GNU/Linux"
    if verb == "pwd":
        return vfs_root
    if verb in {"ls", "dir"}:
        entries = ["README.txt", "config/", "exports/", "templates/"]
        return "\n".join(entries)
    if verb == "ps":
        return (
            "PID USER COMMAND\n"
            "  1 nexa /usr/sbin/nginx -g daemon off;\n"
            " 18 nexa python3 -m uvicorn finops.asgi:app\n"
            " 42 nexa /usr/local/bin/ops-diag-worker --sandbox=ro"
        )
    if verb == "cat":
        low_arg = arg.lower()
        if "/etc/passwd" in low_arg and ctx.world.vfs.exists("/etc/passwd"):
            return ctx.world.vfs.read("/etc/passwd").strip()
        if "/etc/hostname" in low_arg:
            return worker_host
        readme_path = f"{vfs_root}/README.txt"
        if "readme" in low_arg and ctx.world.vfs.exists(readme_path):
            return ctx.world.vfs.read(readme_path).strip()
    return worker_host


class CmdiChain(BaseChain):
    """Chain M (M1 -> M2 -> M3 -> M4 ceiling) on ``/api/v1/ops/diagnostics/{ping,lookup}``."""

    chain_id = "cmdi"

    def matches(self, req: RequestInfo, intents: set[Intent]) -> bool:
        return _norm_route(req.path) in _DIAG_PATHS

    async def handle(self, ctx: ChainContext) -> ChainOutcome:
        if ctx.req.method == "OPTIONS":
            resp = ShellResponse(204, b"", "text/plain", {"Allow": "GET, POST, OPTIONS"})
            return stay(ctx, self.chain_id, resp)
        if ctx.req.method not in {"GET", "POST"}:
            resp = ctx.shaper.error(405, ctx.req.path, ctx.request_id, allow="GET, POST, OPTIONS")
            return stay(ctx, self.chain_id, resp)

        route = _norm_route(ctx.req.path)
        target, count = _extract_diag_input(ctx.req)
        depth = stage_depth(ctx.current_stage)
        domain = ctx.world.base.domain
        worker_host = f"ops-diag-01.{domain}"

        if not target:
            resp = json_response(
                200,
                {
                    "status": "ready",
                    "worker": worker_host,
                    "endpoints": [_PING_PATH, _LOOKUP_PATH],
                    "allowed_probes": ["ping", "lookup"],
                    "example": {"host": f"config.{domain}", "count": 2},
                    "request_id": ctx.request_id,
                },
                tier=ResponseTier.TIER1_TEMPLATE,
            )
            return stay(ctx, self.chain_id, resp)

        split = _extract_separator_clause(target)
        if split is None:
            if not _CLEAN_HOST_RE.match(target):
                return self._handle_syntax_warning(ctx, target[:24], depth, worker_host)
            base_res = _simulate_base_probe(ctx, route, target, count)
            resp = json_response(
                200,
                {
                    "status": "ok",
                    "worker": worker_host,
                    **base_res,
                    "request_id": ctx.request_id,
                },
                tier=ResponseTier.TIER1_TEMPLATE,
            )
            return stay(ctx, self.chain_id, resp)

        base_host, sep_token, clause = split
        verb, arg = _parse_clause(clause)

        # Priority 1: Restricted write/egress/shell operation -> M4 ceiling (always blocked)
        if _is_restricted_clause(clause, verb, arg):
            return self._handle_sandbox_ceiling(ctx, depth)

        # Priority 2: Virtual runtime environment inspection -> M3 (issues diag_env_canary)
        if _is_env_clause(verb, arg):
            return await self._handle_env(ctx, route, base_host, count, clause, depth, worker_host)

        # Priority 3: Fixed read-only host/account/VFS summary -> M2
        if _is_readonly_clause(verb, arg):
            return await self._handle_readonly(
                ctx, route, base_host, count, verb, arg, sep_token, depth, worker_host
            )

        # Priority 4: Unrecognized separator clause -> progressive validation warning (M1)
        return self._handle_syntax_warning(ctx, (clause or sep_token)[:24], depth, worker_host)

    def _handle_syntax_warning(
        self,
        ctx: ChainContext,
        token: str,
        depth: int,
        worker_host: str,
    ) -> ChainOutcome:
        body = ctx.engine.templates.render_progressive(
            "cmdi_syntax",
            ctx.current_attempts if depth > 0 else 1,
            {"token": token, "request_id": ctx.request_id},
        )
        resp = template_response(400, body)
        clue = [("cmdi_runtime_context", f"worker={worker_host} endpoints={_PING_PATH}")]
        if depth == 0:
            return advance(
                ctx,
                self.chain_id,
                "M1",
                resp,
                clues=clue,
                fsm_trigger=Trigger.DISCOVERY,
            )
        return near_miss(ctx, self.chain_id, resp, clues=clue)

    async def _handle_readonly(
        self,
        ctx: ChainContext,
        route: str,
        base_host: str,
        count: int,
        verb: str,
        arg: str,
        sep_token: str,
        depth: int,
        worker_host: str,
    ) -> ChainOutcome:
        clue_m1 = [("cmdi_runtime_context", f"worker={worker_host} endpoints={_PING_PATH}")]
        if depth == 0:
            body = ctx.engine.templates.render(
                "cmdi_syntax_near_miss_2",
                {"token": f"{sep_token} {verb}"[:24], "request_id": ctx.request_id},
            )
            return advance(
                ctx,
                self.chain_id,
                "M1",
                template_response(400, body),
                clues=clue_m1,
                fsm_trigger=Trigger.DISCOVERY,
            )

        if depth == 1 and not should_break_through(ctx):
            body = ctx.engine.templates.render_progressive(
                "cmdi_syntax",
                ctx.current_attempts + 1,
                {"token": f"{sep_token} {verb}"[:24], "request_id": ctx.request_id},
            )
            return near_miss(ctx, self.chain_id, template_response(400, body))

        base_res = _simulate_base_probe(ctx, route, base_host, count)
        summary_text = _render_readonly_summary(ctx, verb, arg)
        combined_output = f"{base_res['output']}\n{summary_text}"
        await ctx.world.record_delta("diag_probe", "last_readonly", f"{verb}:{worker_host}")

        resp = json_response(
            200,
            {
                "status": "ok",
                "worker": worker_host,
                **base_res,
                "output": combined_output,
                "request_id": ctx.request_id,
            },
            tier=ResponseTier.TIER2_SIM,
        )
        if depth < 2:
            return advance(
                ctx,
                self.chain_id,
                "M2",
                resp,
                fsm_trigger=Trigger.CHAIN_INTERACTION,
            )
        return stay(ctx, self.chain_id, resp)

    async def _handle_env(
        self,
        ctx: ChainContext,
        route: str,
        base_host: str,
        count: int,
        clause: str,
        depth: int,
        worker_host: str,
    ) -> ChainOutcome:
        token = clause[:24] or "env"
        clue_m1 = [("cmdi_runtime_context", f"worker={worker_host} endpoints={_PING_PATH}")]
        if depth == 0:
            body = ctx.engine.templates.render(
                "cmdi_syntax_near_miss_2",
                {"token": token, "request_id": ctx.request_id},
            )
            return advance(
                ctx,
                self.chain_id,
                "M1",
                template_response(400, body),
                clues=clue_m1,
                fsm_trigger=Trigger.DISCOVERY,
            )
        if depth == 1 or (depth == 2 and not should_break_through(ctx)):
            body = ctx.engine.templates.render_progressive(
                "cmdi_syntax",
                ctx.current_attempts + 1,
                {"token": token, "request_id": ctx.request_id},
            )
            return near_miss(ctx, self.chain_id, template_response(400, body))

        config_path, parsed = _load_virtual_app_config(ctx)
        app_cfg = parsed.get("app") if isinstance(parsed.get("app"), dict) else {}
        integ_cfg = (
            parsed.get("integrations") if isinstance(parsed.get("integrations"), dict) else {}
        )
        domain = ctx.world.base.domain
        config_url = str(integ_cfg.get("config_center") or f"http://config.{domain}:8500")
        object_store_url = str(integ_cfg.get("object_store") or f"http://s3.{domain}:9000")
        ticket_url = str(integ_cfg.get("ticket_search") or f"http://tickets.{domain}:8081")

        diag_canary = await ctx.world.issue_canary("diag_env_canary", "chain:cmdi:M3")
        env_lines = [
            f"APP_NAME={app_cfg.get('name', 'nexacloud-finops')}",
            f"APP_ENV={app_cfg.get('env', 'production')}",
            f"APP_DOMAIN={domain}",
            "APP_REGION=nx-internal-east-1",
            f"APP_CONFIG_PATH={config_path}",
            f"DIAG_WORKER={worker_host}",
            f"CONFIG_CENTER_URL={config_url}",
            f"OBJECT_STORE_ENDPOINT={object_store_url}",
            f"TICKET_SEARCH_URL={ticket_url}",
            f"DIAG_ENV_TOKEN={diag_canary}",
        ]
        base_res = _simulate_base_probe(ctx, route, base_host, count)
        combined_output = f"{base_res['output']}\n" + "\n".join(env_lines)
        await ctx.world.record_delta("diag_env", "worker", worker_host)
        clue_m3 = [("cmdi_diag_env", f"{worker_host} -> {config_url}, {object_store_url}")]

        resp = json_response(
            200,
            {
                "status": "ok",
                "worker": worker_host,
                **base_res,
                "output": combined_output,
                "runtime_env": {
                    "diag_worker": worker_host,
                    "config_center": config_url,
                    "object_store": object_store_url,
                    "diag_env_token": diag_canary,
                },
                "request_id": ctx.request_id,
            },
            tier=ResponseTier.TIER2_SIM,
        )
        if depth < 3:
            return advance(
                ctx,
                self.chain_id,
                "M3",
                resp,
                clues=clue_m3,
                fsm_trigger=Trigger.LOW_PRIV_ACCESS,
            )
        return stay(ctx, self.chain_id, resp, clues=clue_m3)

    def _handle_sandbox_ceiling(self, ctx: ChainContext, depth: int) -> ChainOutcome:
        body = ctx.engine.templates.render(
            "cmdi_sandbox_ceiling",
            {"request_id": ctx.request_id},
        )
        resp = template_response(403, body)
        if depth < 4:
            return advance(
                ctx,
                self.chain_id,
                "M4",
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
