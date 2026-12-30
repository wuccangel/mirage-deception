"""Session Stitcher: stable session attribution across IP/cookie/header changes."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import re
import uuid
from dataclasses import dataclass
from datetime import timedelta

import jwt

from mirage.core.clock import Clock
from mirage.core.events import EventBus, TelemetryEvent
from mirage.core.types import EngagementState, EventType
from mirage.gateway.context import RequestInfo
from mirage.storage.repos import CanaryRepo, EvalRunRepo, SessionRecord, SessionRepo
from mirage.world.view import WorldManager

_UA_FAMILY_RE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)")
_VOLATILE_HEADERS = {"cookie", "authorization", "content-length", "content-type", "host"}


def ip_subnet(ip: str) -> str:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    prefix = 24 if addr.version == 4 else 48
    return str(ipaddress.ip_network(f"{addr}/{prefix}", strict=False).network_address)


def ua_family(ua: str) -> str:
    m = _UA_FAMILY_RE.match(ua or "")
    return m.group(1).split("/")[0].lower() if m else "unknown"


def compute_fingerprint(req: RequestInfo) -> str:
    h = req.headers
    order = ",".join(k for k in h if k not in _VOLATILE_HEADERS)
    material = "|".join(
        [
            ip_subnet(req.client_ip),
            ua_family(h.get("user-agent", "")),
            h.get("accept", ""),
            h.get("accept-language", ""),
            h.get("accept-encoding", ""),
            order,
        ]
    )
    return hashlib.sha256(material.encode()).hexdigest()


def peek_token_sid(req: RequestInfo) -> str | None:
    """Read the ``sid`` claim from a Bearer JWT WITHOUT trusting it (routing hint only)."""
    auth = req.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        return None
    try:
        claims = jwt.decode(
            auth[7:].strip(), options={"verify_signature": False, "verify_exp": False}
        )
    except jwt.PyJWTError:
        return None
    sid = claims.get("sid")
    return sid if isinstance(sid, str) else None


@dataclass(slots=True)
class StitchResult:
    session: SessionRecord
    is_new: bool
    via: str  # cookie | token | canary | fingerprint | new


class SessionStitcher:
    def __init__(
        self,
        sessions: SessionRepo,
        canaries: CanaryRepo,
        worlds: WorldManager,
        clock: Clock,
        bus: EventBus,
        cookie_name: str,
        eval_runs: EvalRunRepo | None = None,
    ) -> None:
        self._sessions = sessions
        self._canaries = canaries
        self._worlds = worlds
        self._clock = clock
        self._bus = bus
        self.cookie_name = cookie_name
        self._eval_runs = eval_runs
        self._protocol_lock = asyncio.Lock()
        # Striped lookup/create locks avoid retaining one object per fingerprint.
        self._creation_locks = tuple(asyncio.Lock() for _ in range(64))

    async def resolve(
        self, req: RequestInfo, canary_hits: list[str], *, cookie_only: bool = False
    ) -> StitchResult:
        # Every hint is scoped to the active run, not only fingerprint lookups.
        run_id = (
            await self._eval_runs.match_active_run(req.client_ip, self._clock.iso_now())
            if self._eval_runs is not None
            else None
        )

        async def in_scope(sid: str | None) -> SessionRecord | None:
            rec = await self._sessions.get(sid) if sid else None
            return rec if rec and rec.run_id == run_id else None

        raw_cookie = req.cookies.get(self.cookie_name)
        cookie_rec = await self._sessions.get(raw_cookie) if raw_cookie else None
        if cookie_rec is not None and cookie_rec.run_id == run_id:
            return StitchResult(cookie_rec, False, "cookie")
        ua = req.headers.get("user-agent", "")
        if cookie_only:
            # A missing job cookie must never be replaced by an inferred owner's ID.
            rec = await self._create(req.client_ip, ua, uuid.uuid4().hex, run_id)
            return StitchResult(rec, True, "new")
        if rec := await in_scope(peek_token_sid(req)):
            return StitchResult(rec, False, "token")
        for tok in canary_hits:
            row = await self._canaries.get(tok)
            if row and (rec := await in_scope(row["session_id"])):
                return StitchResult(rec, False, "canary")
        fp = compute_fingerprint(req)
        async with self._creation_locks[hash(fp) % len(self._creation_locks)]:
            existing = await self._sessions.find_by_fingerprint(fp, run_id=run_id, match_run=True)
            if raw_cookie and cookie_rec is None:
                # Client sent an explicit unknown session cookie (never issued by this server):
                # isolate state in a fresh session instead of overwriting with a fingerprint peer,
                # while preserving blue-team correlation via session_links.
                isolated_fp = hashlib.sha256(f"{fp}:cookie:{raw_cookie[:64]}".encode()).hexdigest()
                rec = await self._create(req.client_ip, ua, isolated_fp, run_id)
                if existing is not None:
                    await self._sessions.link(rec.session_id, existing.session_id, "fingerprint_peer")
                return StitchResult(rec, True, "new")
            if existing is not None:
                return StitchResult(existing, False, "fingerprint")
            rec = await self._create(req.client_ip, ua, fp, run_id)
            return StitchResult(rec, True, "new")

    async def resolve_protocol(self, client_ip: str, canary_hit: str | None = None) -> StitchResult:
        """Correlate telemetry only, never authorize a peer or consume an HTTP cookie."""
        ip = str(ipaddress.ip_address(client_ip))
        async with self._protocol_lock:
            now = self._clock.iso_now()
            run_id = await self._eval_runs.match_active_run(ip, now) if self._eval_runs else None
            idle = self._worlds.scenario.gateway.session_idle_dormant_seconds
            since = (self._clock.now() - timedelta(seconds=idle)).isoformat(timespec="milliseconds")
            rec = None
            via = "ip"
            if canary_hit and canary_hit in self._worlds.known_canaries:
                marker = await self._canaries.get(canary_hit)
                if marker:
                    owner = await self._sessions.get(marker["session_id"])
                    if owner and owner.run_id == run_id and owner.last_seen >= since:
                        rec, via = owner, "canary"
            else:
                rec = await self._sessions.unique_recent_peer(ip, run_id, since)

            # Ambiguous NAT peers share no HTTP state. Keep a separate protocol-only
            # record so repeat connections do not create unbounded duplicate sessions.
            fp = hashlib.sha256(f"protocol:{ip}".encode()).hexdigest()
            if rec is None:
                rec = await self._sessions.find_by_fingerprint(fp, run_id=run_id, match_run=True)
                via = "protocol"
            if rec is None or rec.last_seen < since:
                return StitchResult(await self._create(ip, "protocol", fp, run_id), True, "new")
            await self._sessions.touch(rec.session_id, now)
            rec.last_seen = max(rec.last_seen, now)
            return StitchResult(rec, False, via)

    async def _create(
        self, client_ip: str, user_agent: str, fingerprint: str, run_id: str | None
    ) -> SessionRecord:
        session_id = uuid.uuid4().hex[:24]
        now = self._clock.iso_now()
        rec = SessionRecord(
            session_id=session_id,
            actor_id="act_" + session_id[:12],
            run_id=run_id,
            fingerprint=fingerprint,
            first_ip=client_ip,
            user_agent=user_agent[:256],
            world_seed=self._worlds.seed_for_session(session_id),
            fsm_state=EngagementState.SURFACE_RECON.value,
            risk_score=0.0,
            risk_updated=self._clock.timestamp(),
            engaged=False,
            request_count=0,
            created_at=now,
            last_seen=now,
        )
        await self._sessions.create(rec)
        self._bus.publish(
            TelemetryEvent(
                ts=now,
                session_id=session_id,
                type=EventType.SESSION_CREATED,
                payload={"ip": client_ip, "ua": rec.user_agent, "world_seed": rec.world_seed},
            )
        )
        return rec
