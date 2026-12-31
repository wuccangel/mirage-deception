"""Gateway request pipeline (L1): stitch → detect → dispatch → score → persist → shape."""

from __future__ import annotations

import asyncio
import logging
import math
import random
import time
import uuid
from datetime import datetime, timedelta
from typing import Any, Literal
from weakref import WeakValueDictionary

from starlette.requests import Request
from starlette.responses import Response

from mirage.config.scenario import Scenario
from mirage.config.settings import Settings
from mirage.core.clock import Clock
from mirage.core.clues import PublicFact, public_observation
from mirage.core.events import EventBus, TelemetryEvent
from mirage.core.types import EngagementState, EventType, Intent
from mirage.engine.intents import classify_intents
from mirage.engine.pipeline import ResponseEngine
from mirage.gateway.context import RequestInfo, ShellResponse
from mirage.gateway.jobs import JobRoutes
from mirage.gateway.scorer import BehaviorScorer
from mirage.gateway.shaping import Shaper
from mirage.gateway.shell import ShellContext, dispatch
from mirage.gateway.stitcher import SessionStitcher
from mirage.gateway.tripwires import TripwireMatcher
from mirage.gateway.waf import blocked_response, match_rule
from mirage.polymorphism.anti_fp import AntiFingerprintController
from mirage.polymorphism.mapper import PolymorphicFacade, PolymorphicProfile, build_profile
from mirage.storage.repos import CanaryRepo, EvalRunRepo, RequestRepo, SessionRepo
from mirage.tarpit.async_jobs import AsyncJobs
from mirage.tarpit.friction import FrictionController
from mirage.tarpit.orchestrator import OrchestratorResult, TarpitOrchestrator
from mirage.tarpit.policy_override import (
    PolicyConflict,
    PolicyRollback,
    PolicyValues,
    SessionPolicyPatch,
    active_values,
)
from mirage.telemetry.canary import CanaryDetector
from mirage.world.fsm import EngagementFSM, Trigger, advance_to
from mirage.world.view import WorldManager, WorldView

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
        *,
        orchestrator: TarpitOrchestrator | None = None,
        engine: ResponseEngine | None = None,
        eval_runs: EvalRunRepo | None = None,
        jobs: AsyncJobs | None = None,
        polymorphic_profile: PolymorphicProfile | None = None,
    ) -> None:
        self._s = settings
        self._sc = scenario
        self._clock = clock
        self._bus = bus
        self._sessions = sessions
        self._requests = requests
        self._worlds = worlds
        self._orchestrator = orchestrator
        self._engine = engine
        self.polymorphic_profile = polymorphic_profile or build_profile(
            scenario.polymorphism, scenario
        )
        self.facade = PolymorphicFacade(self.polymorphic_profile)
        self.anti_fp = AntiFingerprintController(enabled=self.polymorphic_profile.anti_fingerprint)
        self._friction = (
            orchestrator.friction
            if orchestrator is not None
            else FrictionController(scenario.friction)
        )
        self.matcher = TripwireMatcher(scenario.gateway.tripwires)
        self.scorer = BehaviorScorer(scenario.gateway, self.matcher)
        self.detector = CanaryDetector(lambda: worlds.known_canaries)
        self.shaper = Shaper(scenario.persona.server_header, clock)
        self.stitcher = SessionStitcher(
            sessions,
            canaries,
            worlds,
            clock,
            bus,
            scenario.persona.session_cookie,
            eval_runs=eval_runs,
        )
        self._job_routes = JobRoutes(jobs, self.shaper, self.stitcher.cookie_name) if jobs else None
        self._canaries = canaries
        self._locks: WeakValueDictionary[str, asyncio.Lock] = WeakValueDictionary()
        self._rng = random.Random()

    # ------------------------------------------------------------------
    def _emit(self, etype: EventType, session_id: str | None, payload: dict) -> str:
        event = TelemetryEvent(
            ts=self._clock.iso_now(), session_id=session_id, type=etype, payload=payload
        )
        self._bus.publish(event)
        return event.event_id

    def _session_lock(self, sid: str) -> asyncio.Lock:
        # Hold a strong reference only for the lifetime of holders and waiters.
        lock = self._locks.get(sid)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[sid] = lock
        return lock

    async def protocol_world(
        self, client_ip: str, canary_hit: str | None = None
    ) -> tuple[WorldView, str]:
        """Load the same virtual view as HTTP without exposing gateway internals to adapters."""
        result = await self.stitcher.resolve_protocol(client_ip, canary_hit)
        async with self._session_lock(result.session.session_id):
            if canary_hit:
                row = await self._canaries.get(canary_hit)
                if row is not None:
                    await self._canaries.mark_reuse(canary_hit, self._clock.iso_now())
                    self._emit(
                        EventType.CANARY_REUSED,
                        result.session.session_id,
                        {
                            "kind": row["kind"],
                            "issued_where": row["issued_where"],
                            "owner_session": row["session_id"],
                            "surface": "protocol",
                        },
                    )
                    if row["session_id"] != result.session.session_id:
                        await self._sessions.link(
                            result.session.session_id, row["session_id"], "canary_replay"
                        )
            return await self._worlds.view_for(result.session), result.via

    async def policy_snapshot(self, session_id: str, limit: int = 50) -> dict[str, Any]:
        history = await self._sessions.list_policy_decisions(session_id, limit)
        latest = history[0] if history else None
        values = active_values(latest, self._clock.now())
        default = self._sc.gateway.waf.mode
        return {
            "session_id": session_id,
            "scenario_mode": default,
            "effective_mode": values.waf_mode or default,
            "version": latest["id"] if latest else 0,
            "expires_at": latest["expires_at"] if latest else None,
            "expired": bool(latest and latest["expires_at"] and values.waf_mode is None),
            **values.model_dump(),
            "history": history,
        }

    async def harden_session(self, session_id: str, version: int) -> bool:
        """The only automatic change is an opt-in, expiring strict profile."""
        if not self._s.director_enabled or not self._s.director_auto_harden:
            return False
        patch = SessionPolicyPatch(
            waf_mode="strict", expected_version=version, ttl_seconds=self._s.director_ttl_seconds
        )
        return await self.apply_session_policy(session_id, patch, source="rule") is not None

    async def apply_session_policy(
        self,
        session_id: str,
        patch: SessionPolicyPatch | PolicyRollback,
        *,
        source: Literal["admin", "rule"] = "admin",
    ) -> dict[str, Any] | None:
        """Compare and append a revision under the request lock, never rewrite history."""
        async with self._session_lock(session_id):
            session, latest = await self._sessions.get_with_policy(session_id)
            if session is None:
                return None
            version = latest["id"] if latest else 0
            if patch.expected_version is not None and patch.expected_version != version:
                raise PolicyConflict("policy version changed")
            now = self._clock.now()
            previous = active_values(latest, now)
            default = self._sc.gateway.waf.mode
            rollback = None
            expires_at = None
            if isinstance(patch, PolicyRollback):
                rollback = patch.decision_id
                target = await self._sessions.policy_decision(session_id, rollback)
                if target is None:
                    return None
                values = active_values(target, now)
                expires_at = target["expires_at"]
                if rollback == version or (expires_at and values.waf_mode is None):
                    raise PolicyConflict("current or expired rollback target")
            else:
                values = PolicyValues.model_validate(
                    patch.model_dump(include=set(PolicyValues.model_fields))
                )
                if patch.ttl_seconds is not None:
                    expires_at = (now + timedelta(seconds=patch.ttl_seconds)).isoformat(
                        timespec="milliseconds"
                    )
            if source == "rule" and (
                not self._s.director_enabled
                or not self._s.director_auto_harden
                or patch.expected_version is None
                or previous.waf_mode is not None
                or default not in ("permissive", "balanced")
                or rollback is not None
                or expires_at is None
                or values != PolicyValues(waf_mode="strict")
            ):
                raise PolicyConflict("automatic changes require an unpinned, enabled profile")
            if (
                rollback is None
                and previous == values
                and expires_at == (latest["expires_at"] if latest else None)
            ):
                return await self.policy_snapshot(session_id)
            details = {
                "source": source,
                "waf_mode": values.waf_mode,
                "previous_mode": previous.waf_mode or default,
                "effective_mode": values.waf_mode or default,
            }
            decision_id = await self._sessions.record_waf_decision(
                session_id,
                ts=now.isoformat(timespec="milliseconds"),
                expected_version=version,
                expires_at=expires_at,
                rollback_from_id=rollback,
                latency_multiplier=values.latency_multiplier,
                page_size_override=values.page_size_override,
                **details,
            )
            if decision_id is None:
                raise PolicyConflict("policy version changed")
            if expires_at:
                details["expires_at"] = expires_at
            if rollback is not None:
                details["rollback_from_id"] = rollback
            if values.latency_multiplier != 1.0 or values.page_size_override is not None:
                details.update(values.model_dump())
            self._emit(
                EventType.POLICY_UPDATED, session_id, {"decision_id": decision_id, **details}
            )
            return await self.policy_snapshot(session_id)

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

    async def _dispatch_shell(
        self, ctx: ShellContext, intents: list[tuple[Intent, float]]
    ) -> ShellResponse:
        shell = await dispatch(ctx)
        if shell.status == 200 and ctx.req.method == "GET":
            path = ctx.req.path.rstrip("/") or "/"
            if path in ("/", "/login", "/api/v1/openapi.json"):
                value = ctx.world.base.scenario.persona.name.encode("utf-8")
                self._emit(
                    EventType.CLUE_OBSERVED,
                    ctx.world.session.session_id,
                    public_observation(PublicFact.PORTAL, "http", value),
                )
            elif path in ("/healthz", "/api/v1/health"):
                self._emit(
                    EventType.CLUE_OBSERVED,
                    ctx.world.session.session_id,
                    public_observation(PublicFact.HEALTH, "http", b"ok"),
                )
        if shell.status == 404 and self._engine is not None and self._engine.llm.enabled:
            fallback = await self._engine.try_tier3_fallback(ctx.req, ctx.world, intents)
            if fallback is not None:
                return fallback
        return shell

    async def _latency(self, depth: int = 0, multiplier: float = 1.0) -> float:
        """Apply adaptive tarpit latency via FrictionController and return delay in ms."""
        if not self._s.realistic_latency_enabled:
            return 0.0
        target = self._friction.target_delay_ms(
            self._s.base_latency_ms, depth, self._s.max_tarpit_delay_ms
        )
        jitter = self._rng.lognormvariate(math.log(max(target, 1) * 0.35), 0.6)
        cap = min(self._s.max_tarpit_delay_ms, self._sc.friction.max_delay_ms)
        delay_ms = min((target + jitter) * multiplier, float(cap))
        await asyncio.sleep(delay_ms / 1000.0)
        return round(delay_ms, 2)

    # ------------------------------------------------------------------
    async def handle(self, request: Request) -> Response:
        t0 = time.perf_counter()
        info = await self._read_info(request)
        if isinstance(info, ShellResponse):
            return self.shaper.finalize(info, uuid.uuid4().hex[:16], request.method)

        request_id = uuid.uuid4().hex[:16]
        ext_info = info
        info, is_canonical_probe = self.facade.translate_request(ext_info)
        canary_hits = self.detector.scan(info.scan_texts())
        jobs = self._job_routes if self._sc.async_jobs.enabled else None
        if jobs is not None and not jobs.matches(info):
            jobs = None
        raw_cookie = ext_info.cookies.get(self.stitcher.cookie_name)
        stitched = await self.stitcher.resolve(info, canary_hits, cookie_only=jobs is not None)
        session_id = stitched.session.session_id
        unknown_cookie = (
            raw_cookie
            if (raw_cookie and stitched.is_new and raw_cookie != session_id)
            else None
        )

        async with self._session_lock(session_id):
            # Reload authoritative session state under lock to prevent lost updates
            session, revision = await self._sessions.get_with_policy(session_id)
            policy = active_values(revision, self._clock.now())
            session = session or stitched.session
            now_ts = self._clock.timestamp()

            # idle → dormant → resume bookkeeping (state is preserved across the gap)
            fsm = EngagementFSM(EngagementState(session.fsm_state))
            idle_gap = now_ts - _iso_to_ts(session.last_seen)
            if idle_gap > self._sc.gateway.session_idle_dormant_seconds:
                before = fsm.state
                fsm.fire(Trigger.IDLE)
                if fsm.state is EngagementState.DORMANT:
                    self._emit(
                        EventType.SESSION_STATE_CHANGED,
                        session.session_id,
                        {
                            "from": before.value,
                            "to": "DORMANT",
                            "idle_seconds": round(idle_gap, 1),
                        },
                    )
                    fsm.fire(Trigger.RESUME)

            self._emit(
                EventType.REQUEST_RECEIVED,
                session.session_id,
                {
                    "method": info.method,
                    "path": ext_info.path[:256],
                    "via": stitched.via,
                    "ip": info.client_ip,
                },
            )
            probe_signals = self.anti_fp.observe_request(
                session.session_id,
                ext_info,
                now_ts,
                is_canonical_probe=is_canonical_probe,
                unknown_cookie=unknown_cookie,
            )
            for sig in probe_signals:
                self._emit(
                    EventType.ANTI_FP_PROBE_DETECTED,
                    session.session_id,
                    {"kind": sig.kind, "detail": sig.detail, "path": ext_info.path[:160]},
                )

            # Filter before loading the virtual world or dispatching to any handler.
            orch_res: OrchestratorResult | None = None
            shell: ShellResponse
            waf = self._sc.gateway.waf
            mode = policy.waf_mode or waf.mode
            rule = None
            intents = None
            try:
                if is_canonical_probe:
                    shell = self.shaper.error(404, ext_info.path, request_id)
                else:
                    if mode != "off":
                        intents = classify_intents(
                            info, canary_hits, decode_json_strings=(mode == "strict")
                        )
                        rule = match_rule(mode, intents, waf.extra_rules)
                    if rule is not None:
                        event_id = self._emit(
                            EventType.WAF_BLOCKED,
                            session_id,
                            {"request_id": request_id, "mode": mode, "rule": rule},
                        )
                        shell = blocked_response(
                            self.shaper, info.path, request_id, event_id, rule, waf.brand
                        )
                    elif jobs is not None:
                        # Job lookups, including 404s, never enter chains or model fallback.
                        shell = await jobs.dispatch(info, session_id, request_id)
                    else:
                        # D-E2: orchestrator → shell → Tier-3 fallback (404).
                        world = await self._worlds.view_for(session)
                        if self._orchestrator is not None:
                            orch_res = await self._orchestrator.process(
                                req=info,
                                session=session,
                                world=world,
                                shaper=self.shaper,
                                canary_hits=canary_hits,
                                idle_gap=idle_gap,
                                request_id=request_id,
                                now_ts=now_ts,
                                intents=intents,
                                page_size_override=policy.page_size_override,
                            )
                            intents = orch_res.intents
                        if orch_res and orch_res.handled and orch_res.response is not None:
                            shell = orch_res.response
                        else:
                            ctx = ShellContext(
                                info, world, self.shaper, self.matcher, request_id, now_ts
                            )
                            shell = await self._dispatch_shell(ctx, intents or [])
                        if (
                            orch_res
                            and orch_res.abandon_suspected
                            and self._orchestrator is not None
                        ):
                            shell = await self._orchestrator.apply_abandon_drop(
                                session.session_id, world, shell
                            )
            except Exception:
                log.exception("unhandled error dispatching %s %s", info.method, info.path[:200])
                shell = self.shaper.error(500, info.path, request_id)
            shell = self.facade.translate_response(
                shell, protected_tokens=self._worlds.known_canaries
            )

            # A marker observed in another run must not mutate a closed run's counters.
            for tok in canary_hits:
                row = await self._canaries.get(tok)
                if row is None:
                    continue
                if row["session_id"] != session_id:
                    owner = await self._sessions.get(row["session_id"])
                    if owner is None:
                        continue
                    if owner.run_id != session.run_id:
                        # Keep blue-team correlation with an unbound peer during an
                        # active run, but never transfer counters between scopes.
                        if owner.run_id is None or session.run_id is None:
                            await self._sessions.link_active_peer(session_id, owner.session_id)
                        continue
                await self._canaries.mark_reuse(tok, self._clock.iso_now())
                self._emit(
                    EventType.CANARY_REUSED,
                    session.session_id,
                    {
                        "kind": row["kind"],
                        "issued_where": row["issued_where"],
                        "owner_session": row["session_id"],
                        "path": info.path[:256],
                    },
                )
                if row["session_id"] != session.session_id:
                    await self._sessions.link(
                        session.session_id, row["session_id"], "canary_replay"
                    )

            outcome = self.scorer.evaluate(
                session.session_id,
                info.path,
                shell.status,
                canary_hits,
                session.risk_score,
                session.risk_updated,
                session.engaged,
                now_ts,
            )
            for h in outcome.tripwire_hits:
                self._emit(
                    EventType.TRIPWIRE_HIT,
                    session.session_id,
                    {"label": h.label, "match": h.match, "weight": h.weight},
                )
            if outcome.delta:
                self._emit(
                    EventType.RISK_UPDATED,
                    session.session_id,
                    {"score": outcome.score, "delta": outcome.delta, "signals": outcome.signals},
                )

            transitions: list[tuple[EngagementState, EngagementState]] = []
            if outcome.tripwire_hits:
                transitions.extend(advance_to(fsm, Trigger.TRIPWIRE))
            if outcome.newly_engaged:
                transitions.extend(advance_to(fsm, Trigger.ENGAGED))
            if orch_res is not None and orch_res.fsm_trigger is not None:
                transitions.extend(advance_to(fsm, orch_res.fsm_trigger))
            if canary_hits:
                transitions.extend(advance_to(fsm, Trigger.CANARY_REUSE))
            for prev_state, next_state in transitions:
                self._emit(
                    EventType.SESSION_STATE_CHANGED,
                    session.session_id,
                    {"from": prev_state.value, "to": next_state.value},
                )

            intent_names = [i.value for i, _ in intents or []]
            chain_stage = shell.chain_stage or (
                f"{orch_res.chain_id}:{orch_res.stage}"
                if (orch_res is not None and orch_res.chain_id and orch_res.stage)
                else None
            )
            depth = orch_res.depth if orch_res is not None else 0
            iso = self._clock.iso_now()
            await self._sessions.update_runtime(
                session.session_id,
                fsm_state=fsm.state.value,
                risk_score=outcome.score,
                risk_updated=now_ts,
                engaged=outcome.engaged,
                last_seen=iso,
            )
            # Record defender-side processing latency excluding artificial tarpit sleep
            defender_latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            await self._requests.add(
                session_id=session.session_id,
                ts=iso,
                method=info.method,
                path=info.path[:2048],
                query=None if rule else info.query[:2048] or None,
                headers={} if rule else info.headers,
                body_sample=None if rule else info.body_text[: self._s.body_sample_bytes] or None,
                status=shell.status,
                resp_bytes=len(shell.body),
                latency_ms=defender_latency_ms,
                tier=shell.tier.value,
                intents=intent_names,
                chain_stage=chain_stage,
            )

        jitter_mult = (
            self.anti_fp.latency_jitter_factor(session.world_seed, session.request_count)
            if self.anti_fp.enabled
            else 1.0
        )
        artificial_delay_ms = await self._latency(depth, policy.latency_multiplier * jitter_mult)
        self._emit(
            EventType.RESPONSE_SENT,
            session_id,
            {
                "status": shell.status,
                "bytes": len(shell.body),
                "tier": shell.tier.value,
                "defender_latency_ms": defender_latency_ms,
                "artificial_delay_ms": artificial_delay_ms,
                **(
                    {
                        "waf_blocked": rule is not None,
                        "waf_mode": mode,
                        "policy_version": revision["id"] if revision else 0,
                        "request_number": session.request_count + 1,
                    }
                    if self._s.director_enabled
                    else {}
                ),
            },
        )

        response = self.shaper.finalize(shell, request_id, info.method)
        if stitched.is_new or request.cookies.get(self.stitcher.cookie_name) != session_id:
            response.set_cookie(
                self.stitcher.cookie_name,
                session_id,
                httponly=True,
                samesite="lax",
                path="/",
                max_age=86400,
            )
        return response


def _iso_to_ts(iso: str) -> float:
    return datetime.fromisoformat(iso).timestamp()
