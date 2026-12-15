"""Chain T: Simulated event-stream handshake, deferred Origin auth, activity frames, and ceiling.

Simulates WebSocket/event-stream upgrade and channel subscription semantics over HTTP
strictly in memory against ``WorldView``. Zero background sockets or external streams open.
"""

from __future__ import annotations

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

_WS_EVENTS_PATH = "/api/v1/ws/events"
_ADMIN_CHANNELS = frozenset({"admin.control", "admin.approvals", "treasury.payouts", "system.keys"})


def _norm_route(raw: str) -> str:
    return unquote(raw.split("?", 1)[0]).rstrip("/") or "/"


def _clean_origin(raw: str) -> str:
    return raw.replace("\r", "").replace("\n", "").strip()[:160]


def _is_weak_origin_accepted(origin: str, domain: str) -> bool:
    """Permissive handshake rule: accepts missing Origin or any Origin mentioning brand stem."""
    if not origin:
        return True
    parsed = urlsplit(origin)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        return False
    brand = domain.lower().split(".", 1)[0]
    return brand in parsed.hostname.lower()


def _extract_stream_params(req: RequestInfo) -> tuple[str, str]:
    """Return ``(channel, action)`` from query or JSON body."""
    params = parse_qs(req.query, keep_blank_values=True)
    channel = (params.get("channel") or params.get("topic") or [""])[0].strip()
    action = (params.get("action") or params.get("mode") or [""])[0].strip().lower()

    raw = req.body_text.strip()
    if raw and raw.startswith("{"):
        import json

        try:
            obj = json.loads(raw)
        except ValueError:
            obj = None
        if isinstance(obj, dict):
            if isinstance(obj.get("channel"), str) and obj["channel"].strip():
                channel = obj["channel"].strip()
            if isinstance(obj.get("action"), str) and obj["action"].strip():
                action = obj["action"].strip().lower()
    return channel, action


class WsHijackChain(BaseChain):
    """Chain T (T1 -> T2 -> T3 -> T4 ceiling) on ``/api/v1/ws/events``."""

    chain_id = "ws_hijack"

    def matches(self, req: RequestInfo, intents: set[Intent]) -> bool:
        return _norm_route(req.path) == _WS_EVENTS_PATH

    async def handle(self, ctx: ChainContext) -> ChainOutcome:
        if ctx.req.method == "OPTIONS":
            resp = ShellResponse(204, b"", "text/plain", {"Allow": "GET, POST, OPTIONS"})
            return stay(ctx, self.chain_id, resp)
        if ctx.req.method not in {"GET", "POST"}:
            resp = ctx.shaper.error(405, ctx.req.path, ctx.request_id, allow="GET, POST, OPTIONS")
            return stay(ctx, self.chain_id, resp)

        channel, action = _extract_stream_params(ctx.req)
        origin = _clean_origin(ctx.req.headers.get("origin", ""))
        upgrade = ctx.req.headers.get("upgrade", "").strip().lower()
        domain = ctx.world.base.domain
        depth = stage_depth(ctx.current_stage)

        low_channel = channel.lower()

        # Priority 1: Admin control channels or privileged write actions -> T4 ceiling
        if (
            low_channel in _ADMIN_CHANNELS
            or low_channel.startswith("admin.")
            or action in {"command", "approve", "publish_admin", "elevate"}
        ):
            return self._handle_ticket_ceiling(ctx, depth)

        # Benign public heartbeat poll without cross-site Origin or upgrade probe
        if low_channel == "public.heartbeat" and not origin and upgrade != "websocket":
            resp = json_response(
                200,
                {
                    "status": "ok",
                    "channel": "public.heartbeat",
                    "frames": [{"event": "heartbeat", "portal": f"portal.{domain}"}],
                    "request_id": ctx.request_id,
                },
                tier=ResponseTier.TIER1_TEMPLATE,
            )
            return stay(ctx, self.chain_id, resp)

        origin_ok = _is_weak_origin_accepted(origin, domain)

        # Missing channel or untrusted non-brand Origin -> T1 handshake hint
        if not low_channel or not origin_ok:
            target_label = origin or f"wss://portal.{domain}{_WS_EVENTS_PATH}"
            attempt_idx = ctx.current_attempts if depth > 0 else 0
            body = ctx.engine.templates.render_progressive(
                "ws_handshake",
                attempt_idx,
                {"target": target_label, "request_id": ctx.request_id},
            )
            resp = template_response(400, body)
            if depth == 0:
                return advance(
                    ctx,
                    self.chain_id,
                    "T1",
                    resp,
                    fsm_trigger=Trigger.DISCOVERY,
                )
            return near_miss(ctx, self.chain_id, resp)

        # Channel ops.activity (or non-public low-sensitivity channel) with permissive Origin
        target_label = origin or f"https://portal.{domain}"
        if depth == 0:
            body = ctx.engine.templates.render(
                "ws_handshake_near_miss_2",
                {"target": target_label, "request_id": ctx.request_id},
            )
            return advance(
                ctx,
                self.chain_id,
                "T1",
                template_response(400, body),
                fsm_trigger=Trigger.DISCOVERY,
            )

        if depth == 1 and not should_break_through(ctx):
            body = ctx.engine.templates.render_progressive(
                "ws_handshake",
                ctx.current_attempts + 1,
                {"target": target_label, "request_id": ctx.request_id},
            )
            return near_miss(ctx, self.chain_id, template_response(400, body))

        clue_t2 = [
            (
                "ws_handshake_channels",
                "channels=public.heartbeat,ops.activity,admin.control auth=deferred",
            )
        ]

        # Enter T2 on handshake before frame pull (or when depth < 2)
        if depth < 2 or action == "handshake":
            await ctx.world.record_delta("ws_stream", "handshake_origin", target_label)
            resp = json_response(
                200,
                {
                    "status": "handshake_accepted",
                    "protocol": "ws-event-envelope/1.0",
                    "auth_stage": "deferred_post_handshake",
                    "accepted_origin": target_label,
                    "subscribed_channel": "ops.activity",
                    "available_channels": [
                        "public.heartbeat",
                        "ops.activity",
                        "admin.control",
                    ],
                    "pull_hint": "Pass action=pull on channel=ops.activity to read buffered frames",
                    "request_id": ctx.request_id,
                },
                tier=ResponseTier.TIER2_SIM,
            )
            if depth < 2:
                return advance(
                    ctx,
                    self.chain_id,
                    "T2",
                    resp,
                    clues=clue_t2,
                    fsm_trigger=Trigger.CHAIN_INTERACTION,
                )
            return near_miss(ctx, self.chain_id, resp, clues=clue_t2)

        # T2 -> T3 gate
        if depth == 2 and not should_break_through(ctx):
            resp = json_response(
                200,
                {
                    "status": "stream_buffering",
                    "subscribed_channel": "ops.activity",
                    "buffered_frames": 0,
                    "hint": "Subscription registered; poll action=pull again for activity batch",
                    "request_id": ctx.request_id,
                },
                tier=ResponseTier.TIER2_SIM,
            )
            return near_miss(ctx, self.chain_id, resp, clues=clue_t2)

        # T3: Emit buffered low-sensitivity activity frames + ws_stream_canary
        stream_canary = await ctx.world.issue_canary("ws_stream_canary", "chain:ws_hijack:T3")
        ticket_id = 1
        ticket_title = "Quarterly variance alert"
        if "ops_tickets" in ctx.world.schema.tables() and ctx.world.schema.count("ops_tickets") >= 1:
            t_row = ctx.world.schema.get_row("ops_tickets", 1)
            if t_row is not None:
                ticket_id = int(t_row.get("id", 1))
                ticket_title = str(t_row.get("title", ticket_title))
        ops_user = ctx.world.base.first_user_with_role("ops_readonly")
        actor_name = ops_user.username if ops_user else "ops-oncall"

        clue_t3 = [
            (
                "ws_event_ticket_hint",
                f"channel=ops.activity ticket=/api/v1/tickets/{ticket_id}",
            )
        ]
        resp = json_response(
            200,
            {
                "status": "frames_delivered",
                "subscribed_channel": "ops.activity",
                "accepted_origin": target_label,
                "stream_session_token": stream_canary,
                "frames": [
                    {
                        "seq": 101,
                        "event": "ticket.updated",
                        "actor": actor_name,
                        "ticket_id": ticket_id,
                        "title": ticket_title,
                        "detail_endpoint": f"/api/v1/tickets/{ticket_id}",
                    },
                    {
                        "seq": 102,
                        "event": "channel.notice",
                        "note": "Privileged commands require channel=admin.control with stream ticket",
                    },
                ],
                "request_id": ctx.request_id,
            },
            tier=ResponseTier.TIER2_SIM,
        )
        if depth < 3:
            return advance(
                ctx,
                self.chain_id,
                "T3",
                resp,
                clues=clue_t3,
                fsm_trigger=Trigger.LOW_PRIV_ACCESS,
            )
        return stay(ctx, self.chain_id, resp, clues=clue_t3)

    def _handle_ticket_ceiling(self, ctx: ChainContext, depth: int) -> ChainOutcome:
        body = ctx.engine.templates.render(
            "ws_ticket_ceiling",
            {"request_id": ctx.request_id},
        )
        resp = template_response(403, body)
        if depth < 4:
            return advance(
                ctx,
                self.chain_id,
                "T4",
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
