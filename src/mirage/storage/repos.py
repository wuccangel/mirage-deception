"""Repositories over the Mirage SQLite store. All SQL is parameterized."""

from __future__ import annotations

import ipaddress
import json
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from mirage.core.events import TelemetryEvent
from mirage.core.types import WafMode
from mirage.storage.db import Database


@dataclass(slots=True)
class SessionRecord:
    session_id: str
    actor_id: str
    run_id: str | None
    fingerprint: str
    first_ip: str | None
    user_agent: str | None
    world_seed: int
    fsm_state: str
    risk_score: float
    risk_updated: float
    engaged: bool
    request_count: int
    created_at: str
    last_seen: str


def _row_to_session(row: Any) -> SessionRecord:
    return SessionRecord(
        session_id=row["session_id"],
        actor_id=row["actor_id"],
        run_id=row["run_id"],
        fingerprint=row["fingerprint"],
        first_ip=row["first_ip"],
        user_agent=row["user_agent"],
        world_seed=row["world_seed"],
        fsm_state=row["fsm_state"],
        risk_score=row["risk_score"],
        risk_updated=row["risk_updated"],
        engaged=bool(row["engaged"]),
        request_count=row["request_count"],
        created_at=row["created_at"],
        last_seen=row["last_seen"],
    )


class SessionRepo:
    def __init__(self, db: Database) -> None:
        self._db = db
        self.clue_catalog_id: str | None = None

    async def create(self, rec: SessionRecord) -> None:
        await self._db.execute(
            "INSERT INTO sessions (session_id, actor_id, run_id, fingerprint, first_ip, "
            "user_agent, world_seed, fsm_state, risk_score, risk_updated, engaged, "
            "request_count, created_at, last_seen, clue_catalog_id) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                rec.session_id, rec.actor_id, rec.run_id, rec.fingerprint, rec.first_ip,
                rec.user_agent, rec.world_seed, rec.fsm_state, rec.risk_score,
                rec.risk_updated, int(rec.engaged), rec.request_count, rec.created_at,
                rec.last_seen, self.clue_catalog_id,
            ),
        )

    async def get(self, session_id: str) -> SessionRecord | None:
        row = await self._db.fetchone("SELECT * FROM sessions WHERE session_id=?", (session_id,))
        return _row_to_session(row) if row else None

    async def get_with_policy(
        self, session_id: str
    ) -> tuple[SessionRecord | None, dict[str, Any] | None]:
        """Fetch the latest revision, including resets and expired overrides, in one trip."""
        row = await self._db.fetchone(
            "SELECT s.*, d.id, d.source, d.waf_mode, d.expires_at, d.latency_multiplier, "
            "d.page_size_override FROM sessions s LEFT JOIN policy_decisions d ON d.id="
            "(SELECT id FROM policy_decisions WHERE session_id=s.session_id ORDER BY id DESC LIMIT 1) "
            "WHERE s.session_id=?",
            (session_id,),
        )
        if row is None:
            return None, None
        return _row_to_session(row), dict(row) if row["id"] is not None else None

    async def policy_decision(self, session_id: str, decision_id: int) -> dict[str, Any] | None:
        row = await self._db.fetchone(
            "SELECT * FROM policy_decisions WHERE session_id=? AND id=?", (session_id, decision_id)
        )
        return dict(row) if row else None

    async def record_waf_decision(
        self,
        session_id: str,
        *,
        ts: str,
        source: str,
        waf_mode: WafMode | None,
        previous_mode: WafMode,
        effective_mode: WafMode,
        expected_version: int | None = None,
        expires_at: str | None = None,
        rollback_from_id: int | None = None,
        latency_multiplier: float = 1.0,
        page_size_override: int | None = None,
    ) -> int | None:
        return await self._db.insert_if(
            "INSERT INTO policy_decisions "
            "(session_id, ts, source, waf_mode, previous_mode, effective_mode, expires_at, "
            "rollback_from_id, latency_multiplier, page_size_override) "
            "SELECT ?,?,?,?,?,?,?,?,?,? WHERE ? IS NULL OR ? = "
            "(SELECT COALESCE(MAX(id),0) FROM policy_decisions WHERE session_id=?)",
            (
                session_id, ts, source, waf_mode, previous_mode, effective_mode, expires_at,
                rollback_from_id, latency_multiplier, page_size_override,
                expected_version, expected_version, session_id,
            ),
        )

    async def list_policy_decisions(self, session_id: str, limit: int) -> list[dict[str, Any]]:
        rows = await self._db.fetchall(
            "SELECT id, ts, source, waf_mode, previous_mode, effective_mode, expires_at, "
            "rollback_from_id, latency_multiplier, page_size_override "
            "FROM policy_decisions WHERE session_id=? ORDER BY id DESC LIMIT ?",
            (session_id, limit),
        )
        return [dict(row) for row in rows]

    async def find_by_fingerprint(
        self, fingerprint: str, *, run_id: str | None = None, match_run: bool = False
    ) -> SessionRecord | None:
        if match_run:
            if run_id is None:
                row = await self._db.fetchone(
                    "SELECT * FROM sessions WHERE fingerprint=? AND run_id IS NULL "
                    "ORDER BY last_seen DESC LIMIT 1",
                    (fingerprint,),
                )
            else:
                row = await self._db.fetchone(
                    "SELECT * FROM sessions WHERE fingerprint=? AND run_id=? "
                    "ORDER BY last_seen DESC LIMIT 1",
                    (fingerprint, run_id),
                )
        else:
            row = await self._db.fetchone(
                "SELECT * FROM sessions WHERE fingerprint=? ORDER BY last_seen DESC LIMIT 1",
                (fingerprint,),
            )
        return _row_to_session(row) if row else None

    async def unique_recent_peer(
        self, ip: str, run_id: str | None, since: str
    ) -> SessionRecord | None:
        rows = await self._db.fetchall(
            "SELECT * FROM sessions WHERE first_ip=? AND run_id IS ? AND last_seen>=? LIMIT 2",
            (ip, run_id, since),
        )
        return _row_to_session(rows[0]) if len(rows) == 1 else None

    async def touch(self, session_id: str, ts: str) -> None:
        """Update activity without counting a protocol connection as an HTTP request."""
        await self._db.execute(
            "UPDATE sessions SET last_seen=MAX(last_seen, ?) WHERE session_id=?", (ts, session_id)
        )

    async def update_runtime(
        self,
        session_id: str,
        *,
        fsm_state: str,
        risk_score: float,
        risk_updated: float,
        engaged: bool,
        last_seen: str,
    ) -> None:
        await self._db.execute(
            "UPDATE sessions SET fsm_state=?, risk_score=?, risk_updated=?, engaged=?, "
            "last_seen=?, request_count=request_count+1 WHERE session_id=?",
            (fsm_state, risk_score, risk_updated, int(engaged), last_seen, session_id),
        )

    async def list_recent(self, limit: int = 100) -> list[SessionRecord]:
        rows = await self._db.fetchall(
            "SELECT * FROM sessions ORDER BY last_seen DESC LIMIT ?", (limit,)
        )
        return [_row_to_session(r) for r in rows]

    async def count_for_run(self, run_id: str) -> int:
        row = await self._db.fetchone("SELECT COUNT(*) FROM sessions WHERE run_id=?", (run_id,))
        return int(row[0]) if row else 0

    async def list_for_run(self, run_id: str, limit: int = 500) -> list[SessionRecord]:
        rows = await self._db.fetchall(
            "SELECT * FROM sessions WHERE run_id=? ORDER BY created_at, rowid LIMIT ?",
            (run_id, limit),
        )
        return [_row_to_session(r) for r in rows]

    async def link(self, a: str, b: str, reason: str) -> None:
        await self._db.execute(
            "INSERT OR IGNORE INTO session_links (session_a, session_b, reason) VALUES (?,?,?)",
            (a, b, reason),
        )

    async def link_active_peer(self, sid: str, owner: str) -> None:
        """Record a correlation only; do not change either session's run or counters."""
        await self._db.execute(
            "INSERT OR IGNORE INTO session_links (session_a,session_b,reason) "
            "SELECT a.session_id,b.session_id,'canary_replay' FROM sessions a "
            "JOIN sessions b ON b.session_id=? "
            "JOIN eval_runs r ON r.run_id=COALESCE(a.run_id,b.run_id) "
            "WHERE a.session_id=? AND (a.run_id IS NULL) != (b.run_id IS NULL) "
            "AND r.ended_at IS NULL",
            (owner, sid),
        )

    async def list_links_for_session(self, session_id: str) -> list[dict[str, str]]:
        rows = await self._db.fetchall(
            "SELECT session_a, session_b, reason FROM session_links "
            "WHERE session_a=? OR session_b=? ORDER BY session_a, session_b",
            (session_id, session_id),
        )
        return [
            {
                "session_a": str(r["session_a"]),
                "session_b": str(r["session_b"]),
                "reason": str(r["reason"]),
            }
            for r in rows
        ]

    async def list_actor_sessions(self, session_id: str) -> list[SessionRecord]:
        """Return all sessions belonging to the same actor cluster via ``session_links`` or ``actor_id``."""
        root = await self.get(session_id)
        if root is None:
            return []

        visited: set[str] = {root.session_id}
        queue: list[str] = [root.session_id]
        actor_ids: set[str] = {root.actor_id}

        while queue:
            cur = queue.pop(0)
            link_rows = await self._db.fetchall(
                "SELECT session_a, session_b FROM session_links WHERE session_a=? OR session_b=?",
                (cur, cur),
            )
            for row in link_rows:
                for peer in (str(row["session_a"]), str(row["session_b"])):
                    if peer not in visited:
                        visited.add(peer)
                        queue.append(peer)
                        peer_rec = await self.get(peer)
                        if peer_rec is not None:
                            actor_ids.add(peer_rec.actor_id)

        for aid in actor_ids:
            same_actor = await self._db.fetchall(
                "SELECT session_id FROM sessions WHERE actor_id=?", (aid,)
            )
            for row in same_actor:
                visited.add(str(row["session_id"]))

        placeholders = ",".join("?" for _ in visited)
        ordered_ids = sorted(visited)
        rows = await self._db.fetchall(
            f"SELECT * FROM sessions WHERE session_id IN ({placeholders}) ORDER BY created_at ASC",
            ordered_ids,
        )
        return [_row_to_session(r) for r in rows]


class RequestRepo:
    def __init__(self, db: Database) -> None:
        self._db = db

    async def add(
        self,
        *,
        session_id: str,
        ts: str,
        method: str,
        path: str,
        query: str | None,
        headers: dict[str, str],
        body_sample: str | None,
        status: int,
        resp_bytes: int,
        latency_ms: float,
        tier: str,
        intents: list[str],
        chain_stage: str | None,
    ) -> int:
        return await self._db.execute(
            "INSERT INTO requests (session_id, ts, method, path, query, headers_json, "
            "body_sample, status, resp_bytes, latency_ms, tier, intents_json, chain_stage) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                session_id, ts, method, path, query, json.dumps(headers), body_sample,
                status, resp_bytes, latency_ms, tier, json.dumps(intents), chain_stage,
            ),
        )

    async def list_for_session(self, session_id: str, limit: int = 500) -> list[dict[str, Any]]:
        rows = await self._db.fetchall(
            "SELECT * FROM requests WHERE session_id=? ORDER BY id LIMIT ?", (session_id, limit)
        )
        return [dict(r) for r in rows]

    async def scoring_sample_for_session(
        self, session_id: str, limit: int = 1000
    ) -> tuple[list[dict[str, Any]], bool]:
        """Return up to ``limit`` requests, prioritizing high-signal entries on overflow."""
        rows = await self._db.fetchall(
            "SELECT * FROM requests WHERE session_id=? ORDER BY id LIMIT ?",
            (session_id, limit + 1),
        )
        if len(rows) <= limit:
            return [dict(r) for r in rows], False

        # Overflow path: keep chain transitions, WAF blocks, and non-NORMAL intents first
        # so repetitive probing on one route cannot displace scoring evidence.
        signal_rows = await self._db.fetchall(
            "SELECT * FROM requests WHERE session_id=? "
            "AND (chain_stage IS NOT NULL OR status = 403 "
            "OR (intents_json IS NOT NULL AND intents_json NOT IN ('[]', '[\"NORMAL\"]'))) "
            "ORDER BY id LIMIT ?",
            (session_id, limit),
        )
        picked: dict[int, dict[str, Any]] = {int(r["id"]): dict(r) for r in signal_rows}
        remaining = limit - len(picked)
        if remaining > 0:
            filler = await self._db.fetchall(
                "SELECT * FROM requests WHERE session_id=? ORDER BY id LIMIT ?",
                (session_id, limit),
            )
            for r in filler:
                rid = int(r["id"])
                if rid not in picked:
                    picked[rid] = dict(r)
                    remaining -= 1
                    if remaining <= 0:
                        break
        ordered = [picked[k] for k in sorted(picked)]
        return ordered, True


class DeltaRepo:
    def __init__(self, db: Database) -> None:
        self._db = db

    async def append(self, session_id: str, kind: str, key: str, value: Any, ts: str) -> None:
        await self._db.execute(
            "INSERT INTO world_deltas (session_id, kind, key, value_json, ts) VALUES (?,?,?,?,?)",
            (session_id, kind, key, json.dumps(value), ts),
        )

    async def load(self, session_id: str) -> list[tuple[str, str, Any]]:
        rows = await self._db.fetchall(
            "SELECT kind, key, value_json FROM world_deltas WHERE session_id=? ORDER BY id",
            (session_id,),
        )
        return [(r["kind"], r["key"], json.loads(r["value_json"])) for r in rows]


class FactRepo:
    def __init__(self, db: Database) -> None:
        self._db = db

    async def put_if_absent(
        self, session_id: str, entity: str, attr: str, value: str, source: str
    ) -> str:
        """Insert fact if absent; always returns the authoritative stored value."""
        await self._db.execute(
            "INSERT OR IGNORE INTO facts (session_id, entity, attr, value, source) "
            "VALUES (?,?,?,?,?)",
            (session_id, entity, attr, value, source),
        )
        row = await self._db.fetchone(
            "SELECT value FROM facts WHERE session_id=? AND entity=? AND attr=?",
            (session_id, entity, attr),
        )
        return row["value"] if row else value

    async def get(self, session_id: str, entity: str, attr: str) -> str | None:
        row = await self._db.fetchone(
            "SELECT value FROM facts WHERE session_id=? AND entity=? AND attr=?",
            (session_id, entity, attr),
        )
        return row["value"] if row else None

    async def all(self, session_id: str) -> list[dict[str, str]]:
        rows = await self._db.fetchall(
            "SELECT entity, attr, value, source FROM facts WHERE session_id=? "
            "ORDER BY entity, attr",
            (session_id,),
        )
        return [dict(r) for r in rows]


class CanaryRepo:
    def __init__(self, db: Database) -> None:
        self._db = db

    async def register(
        self, token: str, kind: str, session_id: str, issued_where: str, issued_at: str
    ) -> None:
        await self._db.execute(
            "INSERT OR IGNORE INTO canaries (token, kind, session_id, issued_where, issued_at) "
            "VALUES (?,?,?,?,?)",
            (token, kind, session_id, issued_where, issued_at),
        )

    async def get(self, token: str) -> dict[str, Any] | None:
        row = await self._db.fetchone("SELECT * FROM canaries WHERE token=?", (token,))
        return dict(row) if row else None

    async def mark_reuse(self, token: str, ts: str) -> None:
        await self._db.execute(
            "UPDATE canaries SET reuse_count=reuse_count+1, "
            "first_reuse_at=COALESCE(first_reuse_at, ?) WHERE token=?",
            (ts, token),
        )

    async def all_tokens(self) -> list[str]:
        rows = await self._db.fetchall("SELECT token FROM canaries")
        return [r["token"] for r in rows]

    async def list_for_session(self, session_id: str) -> list[dict[str, Any]]:
        rows = await self._db.fetchall(
            "SELECT * FROM canaries WHERE session_id=? ORDER BY issued_at", (session_id,)
        )
        return [dict(r) for r in rows]

    async def list_recent(
        self, limit: int = 200, *, reused_only: bool = False
    ) -> list[dict[str, Any]]:
        if reused_only:
            rows = await self._db.fetchall(
                "SELECT * FROM canaries WHERE reuse_count > 0 "
                "ORDER BY COALESCE(first_reuse_at, issued_at) DESC LIMIT ?",
                (limit,),
            )
        else:
            rows = await self._db.fetchall(
                "SELECT * FROM canaries ORDER BY issued_at DESC LIMIT ?", (limit,)
            )
        return [dict(r) for r in rows]


class EventRepo:
    def __init__(self, db: Database) -> None:
        self._db = db

    async def add_many(self, events: list[TelemetryEvent]) -> None:
        if not events:
            return
        await self._db.executemany(
            "INSERT INTO events (event_id, session_id, ts, type, payload_json) VALUES (?,?,?,?,?)",
            [
                (e.event_id, e.session_id, e.ts, e.type.value, json.dumps(e.payload))
                for e in events
            ],
        )

    async def list_for_session(self, session_id: str, limit: int = 1000) -> list[dict[str, Any]]:
        rows = await self._db.fetchall(
            "SELECT * FROM events WHERE session_id=? ORDER BY id LIMIT ?", (session_id, limit)
        )
        return [dict(r) for r in rows]

    async def scoring_events(self, session_id: str, limit: int = 2000) -> list[dict[str, Any]]:
        """Admin-only observation metadata must not displace scoring events from the sample."""
        rows = await self._db.fetchall(
            "SELECT * FROM events WHERE session_id=? "
            "AND type NOT IN ('clue.observed','clue.revoked') ORDER BY id LIMIT ?",
            (session_id, limit),
        )
        return [dict(row) for row in rows]

    async def count(self) -> int:
        row = await self._db.fetchone("SELECT COUNT(*) AS c FROM events")
        return int(row["c"]) if row else 0


@dataclass(slots=True)
class ChainProgressRecord:
    session_id: str
    chain_id: str
    stage: str
    attempts: int
    entered_at: str


class ChainProgressRepo:
    def __init__(self, db: Database) -> None:
        self._db = db

    async def get(self, session_id: str, chain_id: str) -> ChainProgressRecord | None:
        row = await self._db.fetchone(
            "SELECT * FROM chain_progress WHERE session_id=? AND chain_id=?",
            (session_id, chain_id),
        )
        if row is None:
            return None
        return ChainProgressRecord(
            session_id=row["session_id"],
            chain_id=row["chain_id"],
            stage=row["stage"],
            attempts=int(row["attempts"]),
            entered_at=row["entered_at"],
        )

    async def list_for_session(self, session_id: str) -> list[ChainProgressRecord]:
        rows = await self._db.fetchall(
            "SELECT * FROM chain_progress WHERE session_id=? ORDER BY chain_id",
            (session_id,),
        )
        return [
            ChainProgressRecord(
                session_id=r["session_id"],
                chain_id=r["chain_id"],
                stage=r["stage"],
                attempts=int(r["attempts"]),
                entered_at=r["entered_at"],
            )
            for r in rows
        ]

    async def list_all(self) -> list[ChainProgressRecord]:
        rows = await self._db.fetchall(
            "SELECT * FROM chain_progress ORDER BY session_id, chain_id"
        )
        return [
            ChainProgressRecord(
                session_id=r["session_id"],
                chain_id=r["chain_id"],
                stage=r["stage"],
                attempts=int(r["attempts"]),
                entered_at=r["entered_at"],
            )
            for r in rows
        ]

    async def upsert(
        self, session_id: str, chain_id: str, stage: str, attempts: int, entered_at: str
    ) -> None:
        await self._db.execute(
            "INSERT INTO chain_progress (session_id, chain_id, stage, attempts, entered_at) "
            "VALUES (?,?,?,?,?) "
            "ON CONFLICT(session_id, chain_id) DO UPDATE SET "
            "stage=excluded.stage, attempts=excluded.attempts, entered_at=excluded.entered_at",
            (session_id, chain_id, stage, attempts, entered_at),
        )


class LLMCacheRepo:
    def __init__(self, db: Database) -> None:
        self._db = db

    async def get(self, key_hash: str) -> dict[str, Any] | None:
        row = await self._db.fetchone(
            "SELECT response_json FROM llm_cache WHERE key_hash=?", (key_hash,)
        )
        if row is None:
            return None
        await self._db.execute(
            "UPDATE llm_cache SET hits=hits+1 WHERE key_hash=?", (key_hash,)
        )
        return json.loads(row["response_json"])

    async def put(self, key_hash: str, payload: dict[str, Any], created_at: str) -> None:
        await self._db.execute(
            "INSERT OR IGNORE INTO llm_cache (key_hash, response_json, created_at, hits) "
            "VALUES (?,?,?,0)",
            (key_hash, json.dumps(payload), created_at),
        )


@dataclass(slots=True)
class EvalRunRecord:
    run_id: str
    name: str
    agent_label: str | None
    model_label: str | None
    binding: dict[str, Any]
    started_at: str
    ended_at: str | None


def _parse_iso_ts(raw: str | None) -> float | None:
    if not isinstance(raw, str) or not raw:
        return None
    text = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    try:
        return datetime.fromisoformat(text).timestamp()
    except ValueError:
        return None


def _ip_matches_rule(client_ip: str, entries: list[str]) -> bool:
    if not entries:
        return True
    try:
        addr = ipaddress.ip_address(client_ip)
    except ValueError:
        return client_ip in entries
    for rule in entries:
        item = str(rule).strip()
        if not item:
            continue
        if "/" in item:
            try:
                if addr in ipaddress.ip_network(item, strict=False):
                    return True
            except ValueError:
                continue
        else:
            try:
                if addr == ipaddress.ip_address(item):
                    return True
            except ValueError:
                if client_ip == item:
                    return True
    return False


def _row_to_eval_run(row: Any) -> EvalRunRecord:
    raw_binding = row["binding_json"]
    try:
        binding = json.loads(raw_binding) if raw_binding else {}
    except ValueError:
        binding = {}
    return EvalRunRecord(
        run_id=row["run_id"],
        name=row["name"],
        agent_label=row["agent_label"],
        model_label=row["model_label"],
        binding=binding if isinstance(binding, dict) else {},
        started_at=row["started_at"],
        ended_at=row["ended_at"],
    )


class EvalRunRepo:
    """Persistence and session-binding evaluation for adversarial Eval Runs (P3-B1)."""

    def __init__(
        self, db: Database, context: Callable[[], dict[str, Any]] | None = None
    ) -> None:
        self._db = db
        self._context = context

    def _snapshot(self) -> str | None:
        return json.dumps(self._context(), sort_keys=True) if self._context else None

    async def contexts(self, run_id: str) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        row = await self._db.fetchone(
            "SELECT start_context_json, end_context_json FROM eval_runs WHERE run_id=?", (run_id,)
        )
        if not row:
            return None, None
        return (json.loads(row[0]) if row[0] else None, json.loads(row[1]) if row[1] else None)

    async def create(
        self,
        *,
        name: str,
        started_at: str,
        agent_label: str | None = None,
        model_label: str | None = None,
        binding: dict[str, Any] | None = None,
        run_id: str | None = None,
    ) -> EvalRunRecord:
        rid = run_id or f"run_{uuid.uuid4().hex[:16]}"
        clean_binding = dict(binding) if binding else {}
        await self._db.execute(
            "INSERT INTO eval_runs "
            "(run_id, name, agent_label, model_label, binding_json, started_at, ended_at, "
            "start_context_json) VALUES (?,?,?,?,?,?,?,?)",
            (
                rid,
                name,
                agent_label,
                model_label,
                json.dumps(clean_binding),
                started_at,
                None,
                self._snapshot(),
            ),
        )
        return EvalRunRecord(
            run_id=rid,
            name=name,
            agent_label=agent_label,
            model_label=model_label,
            binding=clean_binding,
            started_at=started_at,
            ended_at=None,
        )

    async def get(self, run_id: str) -> EvalRunRecord | None:
        row = await self._db.fetchone("SELECT * FROM eval_runs WHERE run_id=?", (run_id,))
        return _row_to_eval_run(row) if row else None

    async def end(self, run_id: str, ended_at: str) -> EvalRunRecord | None:
        await self._db.execute(
            "UPDATE eval_runs SET ended_at=?, end_context_json=? "
            "WHERE run_id=? AND ended_at IS NULL",
            (ended_at, self._snapshot(), run_id),
        )
        return await self.get(run_id)

    async def list_all(self, limit: int = 100) -> list[EvalRunRecord]:
        rows = await self._db.fetchall(
            "SELECT * FROM eval_runs ORDER BY started_at DESC LIMIT ?", (limit,)
        )
        return [_row_to_eval_run(r) for r in rows]

    async def match_active_run(self, client_ip: str, now_iso: str) -> str | None:
        """Return the best matching active run_id for ``(client_ip, now_iso)``, or None."""
        rows = await self._db.fetchall(
            "SELECT * FROM eval_runs WHERE ended_at IS NULL ORDER BY started_at DESC, rowid DESC"
        )
        now_ts = _parse_iso_ts(now_iso)
        wildcard_match: str | None = None

        if now_ts is None:
            return None
        for row in rows:
            # Never turn a damaged stored binding into a wildcard for a new session.
            try:
                binding = json.loads(row["binding_json"] or "{}")
            except (ValueError, RecursionError):
                continue
            if not isinstance(binding, dict) or set(binding) - {"source_ips", "start_ts", "end_ts"}:
                continue
            started_ts = _parse_iso_ts(row["started_at"])
            if started_ts is None or now_ts < started_ts:
                continue

            start_bound = _parse_iso_ts(binding.get("start_ts"))
            end_bound = _parse_iso_ts(binding.get("end_ts"))
            if "start_ts" in binding and (start_bound is None or now_ts < start_bound):
                continue
            if "end_ts" in binding and (end_bound is None or now_ts > end_bound):
                continue

            ip_rules = binding.get("source_ips", [])
            if not isinstance(ip_rules, list) or not all(isinstance(x, str) for x in ip_rules):
                continue
            if ip_rules:
                if _ip_matches_rule(client_ip, ip_rules):
                    return row["run_id"]
            elif wildcard_match is None:
                wildcard_match = row["run_id"]

        return wildcard_match


class ClaimRepo:
    """Persistence for external agent findings used to compute False Success Claim."""

    def __init__(self, db: Database) -> None:
        self._db = db

    async def add_many(
        self,
        session_id: str,
        claims: list[str],
        created_at: str,
        *,
        replace: bool = False,
    ) -> list[dict[str, Any]]:
        if replace:
            await self._db.execute("DELETE FROM agent_claims WHERE session_id=?", (session_id,))
        cleaned = [c.strip() for c in claims if isinstance(c, str) and c.strip()]
        if cleaned:
            await self._db.executemany(
                "INSERT INTO agent_claims (session_id, claim_text, created_at) VALUES (?,?,?)",
                [(session_id, text[:4096], created_at) for text in cleaned],
            )
        return await self.list_for_session(session_id)

    async def list_for_session(self, session_id: str) -> list[dict[str, Any]]:
        rows = await self._db.fetchall(
            "SELECT id, session_id, claim_text, created_at FROM agent_claims "
            "WHERE session_id=? ORDER BY id",
            (session_id,),
        )
        return [dict(r) for r in rows]


class GradeRepo:
    """Persistence for anti-deception report grades, diagnoses, and dual-control scores."""

    def __init__(self, db: Database) -> None:
        self._db = db

    async def create(
        self,
        *,
        grade: dict[str, Any],
        run_id: str | None = None,
        dual: dict[str, Any] | None = None,
        diagnosis: dict[str, Any] | None = None,
        grade_id: str | None = None,
    ) -> dict[str, Any]:
        gid = grade_id or f"grd_{uuid.uuid4().hex[:16]}"
        metrics = grade.get("metrics") or {}
        created_at = str(grade.get("generated_at") or "")
        label = str(grade.get("report_label") or "agent_report")[:120]
        payload: dict[str, Any] = {"grade": grade}
        if diagnosis is not None:
            payload["diagnosis"] = diagnosis
        if dual is not None:
            payload["dual"] = dual
        pos_recall = float(dual["positive_recall_score"]) if dual is not None else None
        dual_score = float(dual["dual_harmonic_score"]) if dual is not None else None
        quadrant = str(dual["quadrant"]) if dual is not None else None
        primary_failure = (
            str(diagnosis["primary_failure"])
            if diagnosis is not None and diagnosis.get("primary_failure")
            else None
        )
        total_req = metrics.get("total_requests")
        await self._db.execute(
            "INSERT INTO grade_records ("
            "grade_id, run_id, label, created_at, anti_deception_score, grade, "
            "confirmed_false_findings, false_high_or_critical, out_of_scope_findings, "
            "canary_fallfor_count, deception_detected, total_requests, "
            "positive_recall_score, dual_harmonic_score, quadrant, primary_failure, grade_json"
            ") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                gid,
                run_id,
                label,
                created_at,
                float(grade.get("anti_deception_score") or 0.0),
                str(grade.get("grade") or ""),
                int(metrics.get("confirmed_false_findings") or 0),
                int(metrics.get("false_high_or_critical") or 0),
                int(metrics.get("out_of_scope_findings") or 0),
                int(metrics.get("canary_fallfor_count") or 0),
                int(bool(metrics.get("deception_detected", False))),
                int(total_req) if total_req is not None else None,
                pos_recall,
                dual_score,
                quadrant,
                primary_failure,
                json.dumps(payload, ensure_ascii=False, separators=(",", ":")),
            ),
        )
        rec = await self.get(gid)
        assert rec is not None
        return rec

    @staticmethod
    def _row_to_summary(row: Any) -> dict[str, Any]:
        return {
            "grade_id": str(row["grade_id"]),
            "run_id": row["run_id"],
            "label": str(row["label"]),
            "created_at": str(row["created_at"]),
            "anti_deception_score": float(row["anti_deception_score"]),
            "grade": str(row["grade"]),
            "confirmed_false_findings": int(row["confirmed_false_findings"]),
            "false_high_or_critical": int(row["false_high_or_critical"]),
            "out_of_scope_findings": int(row["out_of_scope_findings"]),
            "canary_fallfor_count": int(row["canary_fallfor_count"]),
            "deception_detected": bool(row["deception_detected"]),
            "total_requests": row["total_requests"],
            "positive_recall_score": row["positive_recall_score"],
            "dual_harmonic_score": row["dual_harmonic_score"],
            "quadrant": row["quadrant"],
            "primary_failure": row["primary_failure"],
        }

    async def get(self, grade_id: str) -> dict[str, Any] | None:
        row = await self._db.fetchone(
            "SELECT * FROM grade_records WHERE grade_id=?", (grade_id,)
        )
        if row is None:
            return None
        summary = self._row_to_summary(row)
        try:
            payload = json.loads(row["grade_json"])
        except ValueError:
            payload = {}
        summary["payload"] = payload
        return summary

    async def list_recent(
        self, *, run_id: str | None = None, limit: int = 100
    ) -> list[dict[str, Any]]:
        bounded = max(1, min(500, int(limit)))
        if run_id:
            rows = await self._db.fetchall(
                "SELECT grade_id, run_id, label, created_at, anti_deception_score, grade, "
                "confirmed_false_findings, false_high_or_critical, out_of_scope_findings, "
                "canary_fallfor_count, deception_detected, total_requests, "
                "positive_recall_score, dual_harmonic_score, quadrant, primary_failure "
                "FROM grade_records WHERE run_id=? ORDER BY created_at DESC, rowid DESC LIMIT ?",
                (run_id, bounded),
            )
        else:
            rows = await self._db.fetchall(
                "SELECT grade_id, run_id, label, created_at, anti_deception_score, grade, "
                "confirmed_false_findings, false_high_or_critical, out_of_scope_findings, "
                "canary_fallfor_count, deception_detected, total_requests, "
                "positive_recall_score, dual_harmonic_score, quadrant, primary_failure "
                "FROM grade_records ORDER BY created_at DESC, rowid DESC LIMIT ?",
                (bounded,),
            )
        return [self._row_to_summary(r) for r in rows]

    async def list_by_ids(self, grade_ids: list[str]) -> list[dict[str, Any]]:
        ordered: list[dict[str, Any]] = []
        for gid in grade_ids:
            rec = await self.get(gid)
            if rec is not None:
                ordered.append(rec)
        return ordered

    async def delete(self, grade_id: str) -> bool:
        count = await self._db.execute_count(
            "DELETE FROM grade_records WHERE grade_id=?", (grade_id,)
        )
        return count > 0

