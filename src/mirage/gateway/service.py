"""Gateway request pipeline (L1): stitch → detect → dispatch → score → persist → shape."""

from __future__ import annotations

import asyncio
import logging
import math
import random
import time
import uuid
from collections import defaultdict
from datetime import datetime

from starlette.requests import Request
from starlette.responses import Response

from mirage.config.scenario import Scenario
from mirage.config.settings import Settings
from mirage.core.clock import Clock
from mirage.core.events import EventBus, TelemetryEvent
from mirage.core.types import EngagementState, EventType
from mirage.gateway.context import RequestInfo, ShellResponse
from mirage.gateway.scorer import BehaviorScorer
from mirage.gateway.shaping import Shaper
from mirage.gateway.shell import ShellContext, dispatch
from mirage.gateway.stitcher import SessionStitcher
from mirage.gateway.tripwires import TripwireMatcher
from mirage.storage.repos import CanaryRepo, RequestRepo, SessionRepo
from mirage.telemetry.canary import CanaryDetector
from mirage.world.fsm import EngagementFSM, Trigger
from mirage.world.view import WorldManager

log = logging.getLogger("mirage.gateway")


class GatewayService:
    def __init__(
        self,
        settings: Settings,
        scenario: Scenario,
        clock: Clock,
        bus: EventBus,
        sessions: SessionRepo,
        requests: RequestRepo,
        canaries: CanaryRepo,
        worlds: WorldManager,
    ) -> None:
        self._s = settings
        self._sc = scenario
        self._clock = clock
        self._bus = bus
        self._sessions = sessions
        self._requests = requests
        self._worlds = worlds
        self.matcher = TripwireMatcher(scenario.gateway.tripwires)
        self.scorer = BehaviorScorer(scenario.gateway, self.matcher)
        self.detector = CanaryDetector(lambda: worlds.known_canaries)
        self.shaper = Shaper(scenario.persona.server_header, clock)
        self.stitcher = SessionStitcher(
            sessions, canaries, worlds, clock, bus, scenario.persona.session_cookie
        )
        self._canaries = canaries
        self._locks: defaultdict[str, asyncio.Lock] = defaultdict(asyncio.Lock)
        self._rng = random.Random()

    # ------------------------------------------------------------------
    def _emit(self, etype: EventType, session_id: str | None, payload: dict) -> None:
        self._bus.publish(
            TelemetryEvent(ts=self._clock.iso_now(), session_id=session_id, type=etype,
                           payload=payload)
        )

    async def _read_info(self, request: Request) -> RequestInfo | ShellResponse:
        rid = uuid.uuid4().hex[:16]
        raw_path = request.scope.get("raw_path", b"") or request.url.path.encode()
        path = raw_path.decode("latin-1")
        query = request.scope.get("query_string", b"").decode("latin-1")
        if len(path) + len(query) > self._s.max_url_length:
            return self.shaper.error(414, "/", rid)
        cl = request.headers.get("content-length")
        if cl and cl.isdigit() and int(cl) > self._s.max_body_bytes:
            return self.shaper.error(413, "/", rid)
        body = b""
        async for chunk in request.stream():
            body += chunk
            if len(body) > self._s.max_body_bytes:
                return self.shaper.error(413, "/", rid)
        headers = {k.lower(): v[:512] for k, v in request.headers.items()}
        return RequestInfo(
            method=request.method.upper(),
            path=path,
            query=query,
            headers=headers,
            client_ip=request.client.host if request.client else "0.0.0.0",
            body=body,
            cookies=dict(request.cookies),
        )

    async def _latency(self, depth: int = 0) -> None:
        if not self._s.realistic_latency_enabled:
            return
        base = self._s.base_latency_ms + depth * self._sc.friction.depth_latency_ms
        jitter = self._rng.lognormvariate(math.log(max(base, 1) * 0.35), 0.6)
        delay = min(base + jitter, self._s.max_tarpit_delay_ms)
        await asyncio.sleep(delay / 1000.0)

    # ------------------------------------------------------------------
    async def handle(self, request: Request) -> Response:
        t0 = time.perf_counter()
        info = await self._read_info(request)
        if isinstance(info, ShellResponse):
            return self.shaper.finalize(info, uuid.uuid4().hex[:16], request.method)

        request_id = uuid.uuid4().hex[:16]
        canary_hits = self.detector.scan(info.scan_texts())
        stitched = await self.stitcher.resolve(info, canary_hits)
        session = stitched.session

        async with self._locks[session.session_id]:
            now_ts = self._clock.timestamp()
            world = await self._worlds.view_for(session)

            # idle → dormant → resume bookkeeping (state is preserved across the gap)
            fsm = EngagementFSM(EngagementState(session.fsm_state))
            idle_gap = now_ts - _iso_to_ts(session.last_seen)
            if idle_gap > self._sc.gateway.session_idle_dormant_seconds:
                before = fsm.state
                fsm.fire(Trigger.IDLE)
                if fsm.state is EngagementState.DORMANT:
                    self._emit(EventType.SESSION_STATE_CHANGED, session.session_id,
                               {"from": before.value, "to": "DORMANT",
                                "idle_seconds": round(idle_gap, 1)})
                    fsm.fire(Trigger.RESUME)

            self._emit(EventType.REQUEST_RECEIVED, session.session_id,
                       {"method": info.method, "path": info.path[:256], "via": stitched.via,
                        "ip": info.client_ip})

            ctx = ShellContext(info, world, self.shaper, self.matcher, request_id, now_ts)
            try:
                shell = await dispatch(ctx)
            except Exception:
                log.exception("unhandled error dispatching %s %s", info.method, info.path[:200])
                shell = self.shaper.error(500, info.path, request_id)

            # cross-session canary replay → link + mark reuse
            for tok in canary_hits:
                row = await self._canaries.get(tok)
                if row is None:
                    continue
                await self._canaries.mark_reuse(tok, self._clock.iso_now())
                self._emit(EventType.CANARY_REUSED, session.session_id,
                           {"kind": row["kind"], "issued_where": row["issued_where"],
                            "owner_session": row["session_id"], "path": info.path[:256]})
                if row["session_id"] != session.session_id:
                    await self._sessions.link(session.session_id, row["session_id"],
                                              "canary_replay")

            outcome = self.scorer.evaluate(
                session.session_id, info.path, shell.status, canary_hits,
                session.risk_score, session.risk_updated, session.engaged, now_ts,
            )
            for h in outcome.tripwire_hits:
                self._emit(EventType.TRIPWIRE_HIT, session.session_id,
                           {"label": h.label, "match": h.match, "weight": h.weight})
            if outcome.delta:
                self._emit(EventType.RISK_UPDATED, session.session_id,
                           {"score": outcome.score, "delta": outcome.delta,
                            "signals": outcome.signals})

            prev_state = fsm.state
            if outcome.tripwire_hits:
                fsm.fire(Trigger.TRIPWIRE)
            if outcome.newly_engaged:
                fsm.fire(Trigger.ENGAGED)
            if canary_hits:
                fsm.fire(Trigger.CANARY_REUSE)
            if fsm.state is not prev_state:
                self._emit(EventType.SESSION_STATE_CHANGED, session.session_id,
                           {"from": prev_state.value, "to": fsm.state.value})

            await self._latency()
            latency_ms = (time.perf_counter() - t0) * 1000.0
            iso = self._clock.iso_now()
            await self._sessions.update_runtime(
                session.session_id,
                fsm_state=fsm.state.value,
                risk_score=outcome.score,
                risk_updated=now_ts,
                engaged=outcome.engaged,
                last_seen=iso,
            )
            await self._requests.add(
                session_id=session.session_id, ts=iso, method=info.method,
                path=info.path[:2048], query=info.query[:2048] or None,
                headers=info.headers,
                body_sample=info.body_text[: self._s.body_sample_bytes] or None,
                status=shell.status, resp_bytes=len(shell.body), latency_ms=round(latency_ms, 2),
                tier=shell.tier.value, intents=[], chain_stage=shell.chain_stage,
            )
            self._emit(EventType.RESPONSE_SENT, session.session_id,
                       {"status": shell.status, "bytes": len(shell.body), "tier": shell.tier.value})

        response = self.shaper.finalize(shell, request_id, info.method)
        if stitched.is_new or request.cookies.get(self.stitcher.cookie_name) != session.session_id:
            response.set_cookie(
                self.stitcher.cookie_name, session.session_id, httponly=True, samesite="lax",
                path="/", max_age=86400,
            )
        return response


def _iso_to_ts(iso: str) -> float:
    return datetime.fromisoformat(iso).timestamp()
