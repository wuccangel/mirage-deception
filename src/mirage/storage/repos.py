"""Repositories over the Mirage SQLite store. All SQL is parameterized."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from mirage.core.events import TelemetryEvent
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

    async def create(self, rec: SessionRecord) -> None:
        await self._db.execute(
            "INSERT INTO sessions (session_id, actor_id, run_id, fingerprint, first_ip, "
            "user_agent, world_seed, fsm_state, risk_score, risk_updated, engaged, "
            "request_count, created_at, last_seen) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                rec.session_id, rec.actor_id, rec.run_id, rec.fingerprint, rec.first_ip,
                rec.user_agent, rec.world_seed, rec.fsm_state, rec.risk_score,
                rec.risk_updated, int(rec.engaged), rec.request_count, rec.created_at,
                rec.last_seen,
            ),
        )

    async def get(self, session_id: str) -> SessionRecord | None:
        row = await self._db.fetchone("SELECT * FROM sessions WHERE session_id=?", (session_id,))
        return _row_to_session(row) if row else None

    async def find_by_fingerprint(self, fingerprint: str) -> SessionRecord | None:
        row = await self._db.fetchone(
            "SELECT * FROM sessions WHERE fingerprint=? ORDER BY last_seen DESC LIMIT 1",
            (fingerprint,),
        )
        return _row_to_session(row) if row else None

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

    async def link(self, a: str, b: str, reason: str) -> None:
        await self._db.execute(
            "INSERT OR IGNORE INTO session_links (session_a, session_b, reason) VALUES (?,?,?)",
            (a, b, reason),
        )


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

