"""Admin projection over existing event history. No canary tokens or ledger values."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from mirage.core.clues import ClueCatalog
from mirage.storage.db import Database


class ClueRepo:
    def __init__(self, db: Database) -> None:
        self._db = db

    async def register(self, catalog: ClueCatalog) -> str:
        catalog_id = catalog.catalog_id
        await self._db.execute(
            "INSERT OR IGNORE INTO clue_catalogs(catalog_id, catalog_json) VALUES (?,?)",
            (catalog_id, catalog.serialize()),
        )
        return catalog_id

    async def scope(self, sid: str) -> dict[str, Any] | None:
        row = await self._db.fetchone(
            "SELECT s.session_id,s.actor_id,s.run_id,s.created_at,c.catalog_id,c.catalog_json "
            "FROM sessions s LEFT JOIN clue_catalogs c ON s.clue_catalog_id=c.catalog_id "
            "WHERE s.session_id=?",
            (sid,),
        )
        if row is None:
            return None
        scope = dict(row)
        raw = scope.pop("catalog_json")
        catalog = ClueCatalog.load(raw) if raw else None
        if catalog and catalog.catalog_id != scope["catalog_id"]:
            raise ValueError("invalid stored clue catalog")
        scope["catalog"] = catalog
        scope["expires_at"] = None
        if catalog:
            created = datetime.fromisoformat(scope["created_at"])
            scope["expires_at"] = (created + timedelta(seconds=catalog.ttl_seconds)).isoformat(
                timespec="milliseconds"
            )
        return scope

    async def revoke(self, sid: str, clue_id: str, now: str) -> bool:
        """Session-local and idempotent, even across concurrent admin connections."""
        inserted = await self._db.execute_count(
            """
            INSERT OR IGNORE INTO clue_revocations(session_id, clue_id, revoked_at)
            SELECT s.session_id, ?, ? FROM sessions s
            JOIN clue_catalogs c ON s.clue_catalog_id=c.catalog_id
            JOIN json_each(c.catalog_json, '$.definitions') d
            WHERE s.session_id=? AND json_extract(d.value, '$.clue_id')=?
              AND strftime('%Y-%m-%dT%H:%M:%fZ', ?) < strftime('%Y-%m-%dT%H:%M:%fZ',
                  s.created_at, '+' || json_extract(c.catalog_json, '$.ttl_seconds') || ' seconds')
            """,
            (clue_id, now, sid, clue_id, now),
        )
        return bool(inserted)

    async def evidence(self, sid: str) -> list[dict[str, Any]]:
        rows = await self._db.fetchall(
            """
            SELECT clue_id, source, surface, MIN(ts) AS first_at, MAX(ts) AS last_at,
                   COUNT(DISTINCT event_id) AS observations, MIN(supplemental) AS supplemental,
                   MIN(digest) AS min_digest, MAX(digest) AS max_digest,
                   SUM(CASE WHEN source='public' AND (digest IS NULL OR length(digest)<>64
                       OR digest GLOB '*[^a-f0-9]*') THEN 1 ELSE 0 END) AS invalid
            FROM clue_observations WHERE session_id=? GROUP BY clue_id, source, surface
            ORDER BY clue_id, source, surface
            """,
            (sid,),
        )
        return [dict(row) for row in rows]

    async def history(self, sid: str, before: int | None, limit: int) -> list[dict[str, Any]]:
        """Use a stable event ID cursor. Never load raw alert or request payloads."""
        rows = await self._db.fetchall(
            """
            SELECT id, ts, type,
              CASE WHEN type IN ('clue.observed','clue.revealed','clue.revoked')
                THEN json_extract(payload_json,'$.clue_id') END AS clue_id,
              CASE WHEN type='clue.observed' THEN json_extract(payload_json,'$.surface')
                   WHEN type='clue.revealed' THEN 'http' END AS surface,
              CASE WHEN type='clue.revealed' AND json_extract(payload_json,'$.chain')='abandon_drop'
                   THEN 1 ELSE 0 END AS supplemental
            FROM events WHERE session_id=? AND id<? AND json_valid(payload_json)
              AND type IN ('clue.observed','clue.revealed','clue.revoked','canary.issued','canary.reused')
            ORDER BY id DESC LIMIT ?
            """,
            (sid, before if before is not None else 2**63 - 1, limit),
        )
        return [dict(row) for row in rows]

    async def ledger_ids(self, sid: str) -> set[str]:
        rows = await self._db.fetchall(
            "SELECT attr FROM facts WHERE session_id=? AND entity='clue'", (sid,)
        )
        return {row["attr"] for row in rows}

    async def revocations(self, sid: str) -> dict[str, str]:
        rows = await self._db.fetchall(
            "SELECT clue_id, revoked_at FROM clue_revocations WHERE session_id=?", (sid,)
        )
        return {row["clue_id"]: row["revoked_at"] for row in rows}

    async def alert_counts(self, sid: str) -> dict[str, int]:
        rows = await self._db.fetchall(
            "SELECT type, COUNT(DISTINCT event_id) AS n FROM events WHERE session_id=? "
            "AND type IN ('canary.issued','canary.reused') GROUP BY type",
            (sid,),
        )
        counts = {row["type"]: row["n"] for row in rows}
        return {"issued": counts.get("canary.issued", 0), "reused": counts.get("canary.reused", 0)}
