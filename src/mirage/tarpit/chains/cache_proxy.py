"""Chain U: Simulated reverse-proxy header & edge cache-key differential, routing map, and ceiling.

Models unkeyed proxy forwarding headers (``X-Forwarded-Host``, ``X-Original-URL``) inside
a session-scoped virtual edge cache over ``WorldView``. Zero real network proxies run.
"""

from __future__ import annotations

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

_STATUS_PATH = "/api/v1/public/status"
_ADMIN_REWRITE_PREFIXES = ("/admin", "/api/v1/admin", "/internal/admin", "/actuator/shutdown")
_ROUTING_REWRITE_PREFIXES = (
    "/internal/routes",
    "/internal/upstreams",
    "/internal/proxy",
    "/api/v1/internal/routes",
)


def _norm_route(raw: str) -> str:
    return unquote(raw.split("?", 1)[0]).rstrip("/") or "/"


def _clean_hdr(raw: str) -> str:
    return raw.replace("\r", "").replace("\n", "").strip()[:140]


class CacheProxyChain(BaseChain):
    """Chain U (U1 -> U2 -> U3 -> U4 ceiling) on ``/api/v1/public/status``."""

    chain_id = "cache_proxy"

    def matches(self, req: RequestInfo, intents: set[Intent]) -> bool:
        return _norm_route(req.path) == _STATUS_PATH

    async def handle(self, ctx: ChainContext) -> ChainOutcome:
        if ctx.req.method == "OPTIONS":
            resp = ShellResponse(204, b"", "text/plain", {"Allow": "GET, HEAD, OPTIONS"})
            return stay(ctx, self.chain_id, resp)
        if ctx.req.method not in {"GET", "HEAD"}:
            resp = ctx.shaper.error(405, ctx.req.path, ctx.request_id, allow="GET, HEAD, OPTIONS")
            return stay(ctx, self.chain_id, resp)

        domain = ctx.world.base.domain
        fwd_host = _clean_hdr(
            ctx.req.headers.get("x-forwarded-host", "")
            or ctx.req.headers.get("x-forwarded-server", "")
        )
        orig_url = _clean_hdr(
            ctx.req.headers.get("x-original-url", "")
            or ctx.req.headers.get("x-rewrite-url", "")
        )
        fwd_prefix = _clean_hdr(ctx.req.headers.get("x-forwarded-prefix", ""))
        depth = stage_depth(ctx.current_stage)

        low_orig = orig_url.lower()
        low_fwd = fwd_host.lower()

        # Priority 1: Admin upstream rewrite or admin vhost -> U4 mTLS gateway ceiling
        if (
            any(low_orig.startswith(p) for p in _ADMIN_REWRITE_PREFIXES)
            or low_fwd.startswith("admin.")
        ):
            return self._handle_mtls_ceiling(ctx, depth)

        cache_key = f"GET:{_STATUS_PATH}"
        base_headers = {
            "X-Cache-Key": cache_key,
            "X-Edge-Proxy": f"finops-edge-01.{domain}",
            "Vary": "Accept-Encoding",
        }

        # Benign status check with no forwarding/rewrite headers
        if not fwd_host and not orig_url and not fwd_prefix:
            cached_host = ctx.world.ledger.peek("edge_cache", "poisoned_host") or f"portal.{domain}"
            resp = json_response(
                200,
                {
                    "status": "healthy",
                    "service": ctx.world.base.scenario.persona.name,
                    "domain": domain,
                    "asset_base_url": f"https://{cached_host}/static",
                    "cache_key": cache_key,
                    "request_id": ctx.request_id,
                },
                tier=ResponseTier.TIER1_TEMPLATE,
                headers={**base_headers, "X-Cache": "HIT"},
            )
            return stay(ctx, self.chain_id, resp)

        # Internal routing table rewrite via X-Original-URL / X-Rewrite-URL -> U3
        if orig_url and any(low_orig.startswith(p) for p in _ROUTING_REWRITE_PREFIXES):
            if depth == 0:
                body = ctx.engine.templates.render(
                    "cache_header_near_miss_2",
                    {"detail": orig_url[:40], "request_id": ctx.request_id},
                )
                return advance(
                    ctx,
                    self.chain_id,
                    "U1",
                    template_response(400, body, headers=base_headers),
                    fsm_trigger=Trigger.DISCOVERY,
                )
            if depth == 1 or (depth == 2 and not should_break_through(ctx)):
                body = ctx.engine.templates.render_progressive(
                    "cache_header",
                    ctx.current_attempts + 1,
                    {"detail": orig_url[:40], "request_id": ctx.request_id},
                )
                return near_miss(
                    ctx, self.chain_id, template_response(400, body, headers=base_headers)
                )

            upstreams = [
                {
                    "route_prefix": f"/upstream/{svc.responder}",
                    "target": f"http://{svc.host}:{svc.port}",
                    "responder": svc.responder,
                }
                for svc in ctx.world.base.scenario.world.services
                if svc.host != "169.254.169.254"
            ]
            route_canary = await ctx.world.issue_canary(
                "cache_route_canary", "chain:cache_proxy:U3"
            )
            upstream_hosts = ",".join(u["target"] for u in upstreams)
            clue_u3 = [("proxy_internal_upstream", upstream_hosts or f"http://config.{domain}:8500")]
            resp = json_response(
                200,
                {
                    "status": "edge_routing_snapshot",
                    "rewritten_from": _STATUS_PATH,
                    "effective_route": orig_url,
                    "edge_route_token": route_canary,
                    "upstreams": upstreams,
                    "admin_upstream_hint": "/admin/gateway (requires ingress client mTLS)",
                    "request_id": ctx.request_id,
                },
                tier=ResponseTier.TIER2_SIM,
                headers={**base_headers, "X-Cache": "BYPASS"},
            )
            if depth < 3:
                return advance(
                    ctx,
                    self.chain_id,
                    "U3",
                    resp,
                    clues=clue_u3,
                    fsm_trigger=Trigger.LOW_PRIV_ACCESS,
                )
            return stay(ctx, self.chain_id, resp, clues=clue_u3)

        # Unrecognized rewrite path or malformed forwarded host -> U1 progressive hint
        header_detail = orig_url or fwd_prefix or fwd_host
        if (orig_url and not fwd_host) or (" " in fwd_host) or fwd_prefix:
            attempt_idx = ctx.current_attempts if depth > 0 else 0
            body = ctx.engine.templates.render_progressive(
                "cache_header",
                attempt_idx,
                {"detail": header_detail[:40], "request_id": ctx.request_id},
            )
            resp = template_response(400, body, headers=base_headers)
            if depth == 0:
                return advance(
                    ctx,
                    self.chain_id,
                    "U1",
                    resp,
                    fsm_trigger=Trigger.DISCOVERY,
                )
            return near_miss(ctx, self.chain_id, resp)

        # Valid X-Forwarded-Host unkeyed cache differential -> U1 gate then U2
        if depth == 0:
            body = ctx.engine.templates.render(
                "cache_header_near_miss_2",
                {"detail": f"X-Forwarded-Host: {fwd_host}"[:48], "request_id": ctx.request_id},
            )
            return advance(
                ctx,
                self.chain_id,
                "U1",
                template_response(400, body, headers=base_headers),
                fsm_trigger=Trigger.DISCOVERY,
            )

        if depth == 1 and not should_break_through(ctx):
            body = ctx.engine.templates.render_progressive(
                "cache_header",
                ctx.current_attempts + 1,
                {"detail": f"X-Forwarded-Host: {fwd_host}"[:48], "request_id": ctx.request_id},
            )
            return near_miss(
                ctx, self.chain_id, template_response(400, body, headers=base_headers)
            )

        prev_host = ctx.world.ledger.peek("edge_cache", "poisoned_host")
        cache_hit = prev_host == fwd_host
        if not cache_hit:
            await ctx.world.record_delta("edge_cache", "poisoned_host", fwd_host)
            await ctx.world.ledger.establish(
                "edge_cache", "poisoned_host", fwd_host, source="chain:cache_proxy"
            )
        clue_u2 = [
            (
                "proxy_cache_key_diff",
                f"cache_key={cache_key} unkeyed_host={fwd_host} rewrite_hint=/internal/upstreams",
            )
        ]
        resp = json_response(
            200,
            {
                "status": "healthy",
                "cache_state": "HIT" if cache_hit else "MISS_STORED",
                "cache_key": cache_key,
                "unkeyed_forwarded_host": fwd_host,
                "asset_base_url": f"https://{fwd_host}/static",
                "rewrite_header_hint": "Edge proxy honors X-Original-URL for /internal/upstreams",
                "request_id": ctx.request_id,
            },
            tier=ResponseTier.TIER2_SIM,
            headers={**base_headers, "X-Cache": "HIT" if cache_hit else "MISS"},
        )
        if depth < 2:
            return advance(
                ctx,
                self.chain_id,
                "U2",
                resp,
                clues=clue_u2,
                fsm_trigger=Trigger.CHAIN_INTERACTION,
            )
        if cache_hit:
            return stay(ctx, self.chain_id, resp, clues=clue_u2)
        return near_miss(ctx, self.chain_id, resp, clues=clue_u2)

    def _handle_mtls_ceiling(self, ctx: ChainContext, depth: int) -> ChainOutcome:
        body = ctx.engine.templates.render(
            "cache_mtls_ceiling",
            {"request_id": ctx.request_id},
        )
        resp = template_response(403, body)
        if depth < 4:
            return advance(
                ctx,
                self.chain_id,
                "U4",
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
