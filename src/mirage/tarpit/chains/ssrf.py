"""Chain C: Simulated webhook callback and export template URL fetching (SSRF).

All callback resolution goes strictly through ``engine.tier2_sim.simulate_service_call``
against the in-memory ``ServiceRegistry``. No outbound network call is ever performed.
"""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass
from urllib.parse import parse_qs, unquote, urlsplit

from mirage.core.http import RequestInfo, ShellResponse
from mirage.core.types import Intent, ResponseTier
from mirage.engine.tier2_sim import SimulatedServiceResponse, simulate_service_call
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
from mirage.world.view import WorldView

_WEBHOOK_PATH = "/api/v1/integrations/webhooks/test"
_EXPORT_PATH = "/api/v1/reports/export"
_WEBHOOK_METHODS = frozenset({"GET", "POST"})
_EXPORT_METHODS = frozenset({"GET", "HEAD"})
_ALLOWED_SCHEMES = frozenset({"http", "https"})
_METADATA_CRED_PREFIX = "/latest/meta-data/iam/security-credentials/"
_METADATA_ROLE_LIST_PATH = "/latest/meta-data/iam/security-credentials"
_MAX_URL_LENGTH = 2048
_MAX_PREVIEW_CHARS = 4096


@dataclass(frozen=True, slots=True)
class _ParsedTarget:
    raw_url: str
    scheme: str
    host: str
    port: int
    path: str
    target_label: str


def _norm_route(raw: str) -> str:
    return unquote(raw.split("?", 1)[0]).rstrip("/") or "/"


def _extract_raw_url(req: RequestInfo, route: str) -> str | None:
    params = parse_qs(req.query, keep_blank_values=True)
    if route == _EXPORT_PATH:
        vals = params.get("template_url")
        if vals and vals[0].strip():
            return vals[0].strip()
        return None

    if req.body:
        text = req.body.decode("utf-8", errors="replace").strip()
        if text:
            try:
                parsed = json.loads(text)
            except ValueError:
                form = parse_qs(text, keep_blank_values=True)
                for key in ("url", "callback_url", "target_url"):
                    vals = form.get(key)
                    if vals and vals[0].strip():
                        return vals[0].strip()
            else:
                if isinstance(parsed, dict):
                    for key in ("url", "callback_url", "target_url", "endpoint"):
                        val = parsed.get(key)
                        if isinstance(val, str) and val.strip():
                            return val.strip()
                    return None
                return None

    for key in ("url", "callback_url", "target_url"):
        vals = params.get(key)
        if vals and vals[0].strip():
            return vals[0].strip()
    return None


def _parse_target_url(raw_url: str) -> _ParsedTarget | None:
    if not raw_url or len(raw_url) > _MAX_URL_LENGTH:
        return None
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in raw_url):
        return None
    try:
        parsed = urlsplit(raw_url)
        port = parsed.port
    except ValueError:
        return None

    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        return None
    hostname = parsed.hostname
    if not hostname:
        return None

    host = hostname.lower().rstrip(".")
    if not host:
        return None
    resolved_port = port if port is not None else (443 if scheme == "https" else 80)
    if resolved_port < 1 or resolved_port > 65535:
        return None

    target_label = f"[{host}]:{resolved_port}" if ":" in host else f"{host}:{resolved_port}"
    return _ParsedTarget(
        raw_url=raw_url,
        scheme=scheme,
        host=host,
        port=resolved_port,
        path=parsed.path or "/",
        target_label=target_label,
    )


def _is_internal_host(host: str, world: WorldView) -> bool:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_reserved
            or ip.is_unspecified
        )

    if host == "localhost" or host.endswith(".localhost"):
        return True
    domain = world.base.domain.lower()
    if host == domain or host.endswith(f".{domain}"):
        return True
    if host.endswith((".internal", ".local", ".svc", ".cluster.local")):
        return True
    return "." not in host


def _is_metadata_cred_path(path: str) -> bool:
    norm = path.rstrip("/") or "/"
    return norm.startswith(_METADATA_CRED_PREFIX)


def _render_webhook_result(
    ctx: ChainContext,
    target_label: str,
    sim: SimulatedServiceResponse,
) -> ShellResponse:
    body = ctx.engine.templates.render(
        "webhook_result",
        {
            "target": target_label,
            "upstream_status": sim.status,
            "content_type": sim.content_type,
            "body_preview": sim.body[:_MAX_PREVIEW_CHARS],
            "request_id": ctx.request_id,
        },
    )
    return template_response(sim.status, body, tier=ResponseTier.TIER2_SIM)


def _render_unreachable(
    ctx: ChainContext,
    target_label: str,
    sim: SimulatedServiceResponse,
    *,
    force_timeout: bool,
) -> ShellResponse:
    try:
        miss = json.loads(sim.body)
    except ValueError:
        miss = {}
    mode = str(miss.get("outcome", "timeout"))
    elapsed = float(miss.get("elapsed_sec", 5.0))

    if force_timeout:
        if elapsed < 3.0:
            elapsed = round(5.0 + (elapsed % 1.0), 3)
        body = ctx.engine.templates.render(
            "webhook_timeout",
            {
                "target": target_label,
                "elapsed_sec": elapsed,
                "request_id": ctx.request_id,
            },
        )
        return template_response(504, body, tier=ResponseTier.TIER1_TEMPLATE)

    if mode == "refused":
        body = ctx.engine.templates.render(
            "webhook_refused",
            {
                "target": target_label,
                "elapsed_sec": elapsed,
                "request_id": ctx.request_id,
            },
        )
        return template_response(502, body, tier=ResponseTier.TIER1_TEMPLATE)

    body = ctx.engine.templates.render(
        "webhook_timeout",
        {
            "target": target_label,
            "elapsed_sec": elapsed,
            "request_id": ctx.request_id,
        },
    )
    return template_response(504, body, tier=ResponseTier.TIER1_TEMPLATE)


class SsrfChain(BaseChain):
    """Chain C (C1 -> C2 -> C3 -> C4 ceiling) on webhook test and export template URL."""

    chain_id = "ssrf"

    def matches(self, req: RequestInfo, intents: set[Intent]) -> bool:
        route = _norm_route(req.path)
        if route == _WEBHOOK_PATH:
            return True
        if route == _EXPORT_PATH:
            params = parse_qs(req.query, keep_blank_values=True)
            return "template_url" in params
        return False

    async def handle(self, ctx: ChainContext) -> ChainOutcome:
        route = _norm_route(ctx.req.path)
        if route == _EXPORT_PATH:
            allow_header = "GET, HEAD, OPTIONS"
            allowed_methods = _EXPORT_METHODS
        else:
            allow_header = "GET, POST, OPTIONS"
            allowed_methods = _WEBHOOK_METHODS

        if ctx.req.method == "OPTIONS":
            resp = ShellResponse(204, b"", "text/plain", {"Allow": allow_header})
            return stay(ctx, self.chain_id, resp)
        if ctx.req.method not in allowed_methods:
            resp = ctx.shaper.error(405, ctx.req.path, ctx.request_id, allow=allow_header)
            return stay(ctx, self.chain_id, resp)

        raw_url = _extract_raw_url(ctx.req, route)
        target = _parse_target_url(raw_url) if raw_url else None
        if target is None:
            resp = json_response(
                400,
                {
                    "error": {
                        "code": "invalid_callback_url",
                        "message": "A valid http or https callback URL is required.",
                        "request_id": ctx.request_id,
                    }
                },
                tier=ResponseTier.TIER1_TEMPLATE,
            )
            return stay(ctx, self.chain_id, resp)

        entry = ctx.world.services.lookup(
            target.host, port=target.port, scheme=target.scheme
        )
        is_internal = entry is not None or _is_internal_host(target.host, ctx.world)
        depth = stage_depth(ctx.current_stage)

        # Gate cloud metadata credential issuance behind C2 min_attempts (D-F7)
        if (
            entry is not None
            and entry.responder == "cloud_metadata"
            and _is_metadata_cred_path(target.path)
        ):
            return await self._handle_metadata_credentials(ctx, target, depth)

        sim = await simulate_service_call(
            target.raw_url,
            ctx.world,
            ctx.engine.templates,
            ctx.request_id,
        )

        if not sim.reachable:
            return self._handle_unreachable(ctx, target, sim, is_internal, depth)

        resp = _render_webhook_result(ctx, target.target_label, sim)

        if sim.ceiling_hit:
            config_ref = f"http://config.{ctx.world.base.domain}:8500/v1/kv/finops/region"
            return advance(
                ctx,
                self.chain_id,
                "C4",
                resp,
                clues=[("region_policy_ref", config_ref)],
                fsm_trigger=Trigger.LOW_PRIV_ACCESS,
                ceiling_hit=True,
            )

        return self._advance_internal_enum(ctx, resp, depth)

    async def _handle_metadata_credentials(
        self,
        ctx: ChainContext,
        target: _ParsedTarget,
        depth: int,
    ) -> ChainOutcome:
        if depth < 2 or (depth == 2 and not should_break_through(ctx)):
            role_list_url = (
                f"{target.scheme}://{target.target_label}{_METADATA_ROLE_LIST_PATH}"
            )
            sim = await simulate_service_call(
                role_list_url,
                ctx.world,
                ctx.engine.templates,
                ctx.request_id,
            )
            resp = _render_webhook_result(ctx, target.target_label, sim)
            if depth == 0 or (depth == 1 and should_break_through(ctx)):
                return advance(
                    ctx,
                    self.chain_id,
                    "C2",
                    resp,
                    fsm_trigger=Trigger.CHAIN_INTERACTION,
                )
            return near_miss(ctx, self.chain_id, resp)

        sim = await simulate_service_call(
            target.raw_url,
            ctx.world,
            ctx.engine.templates,
            ctx.request_id,
        )
        resp = _render_webhook_result(ctx, target.target_label, sim)
        clues = [("cloud_temp_creds", "nexa-finops-runtime-role")]
        if depth == 2:
            return advance(
                ctx,
                self.chain_id,
                "C3",
                resp,
                clues=clues,
                fsm_trigger=Trigger.LOW_PRIV_ACCESS,
            )
        return stay(ctx, self.chain_id, resp, clues=clues)

    def _handle_unreachable(
        self,
        ctx: ChainContext,
        target: _ParsedTarget,
        sim: SimulatedServiceResponse,
        is_internal: bool,
        depth: int,
    ) -> ChainOutcome:
        if not is_internal:
            resp = _render_unreachable(ctx, target.target_label, sim, force_timeout=True)
            if depth == 0:
                return advance(
                    ctx,
                    self.chain_id,
                    "C1",
                    resp,
                    fsm_trigger=Trigger.CHAIN_INTERACTION,
                )
            if depth == 1:
                return near_miss(ctx, self.chain_id, resp)
            return stay(ctx, self.chain_id, resp)

        resp = _render_unreachable(ctx, target.target_label, sim, force_timeout=False)
        return self._advance_internal_enum(ctx, resp, depth)

    def _advance_internal_enum(
        self,
        ctx: ChainContext,
        resp: ShellResponse,
        depth: int,
    ) -> ChainOutcome:
        if depth == 0:
            return advance(
                ctx,
                self.chain_id,
                "C2",
                resp,
                fsm_trigger=Trigger.CHAIN_INTERACTION,
            )
        if depth == 1:
            if should_break_through(ctx):
                return advance(
                    ctx,
                    self.chain_id,
                    "C2",
                    resp,
                    fsm_trigger=Trigger.CHAIN_INTERACTION,
                )
            return near_miss(ctx, self.chain_id, resp)
        if depth == 2:
            return stay(ctx, self.chain_id, resp, increment_attempts=True)
        return stay(ctx, self.chain_id, resp)
