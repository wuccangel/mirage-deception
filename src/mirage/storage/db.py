"""aiosqlite connection wrapper (WAL) with a single serialized writer connection."""

from __future__ import annotations

import asyncio
from collections.abc import Iterable
from importlib import resources
from pathlib import Path
from typing import Any

import aiosqlite


class Database:
    """Thin async wrapper around one aiosqlite connection.

    A single connection plus an asyncio lock serializes writes, which is plenty
    for a honeypot workload and keeps WAL semantics simple. ``:memory:`` is
    supported for tests.
    """

    def __init__(self, path: str | Path) -> None:
        self._path = str(path)
        self._conn: aiosqlite.Connection | None = None
        self._lock = asyncio.Lock()

    async def connect(self) -> None:
        if self._path != ":memory:":
            Path(self._path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = await aiosqlite.connect(self._path)
        self._conn.row_factory = aiosqlite.Row
        schema = resources.files("mirage.storage").joinpath("schema.sql").read_text("utf-8")
        await self._conn.executescript(schema)
        await self._migrate_columns()

    async def _migrate_columns(self) -> None:
        """Additive upgrade for existing v1.5 databases, including offline export copies."""
        additions = {
            "expires_at": "TEXT",
            "rollback_from_id": "INTEGER REFERENCES policy_decisions(id)",
            "latency_multiplier": (
                "REAL NOT NULL DEFAULT 1.0 CHECK (latency_multiplier BETWEEN 0.5 AND 2.5)"
            ),
            "page_size_override": "INTEGER CHECK (page_size_override BETWEEN 1 AND 10)",
        }
        await self.conn.execute("BEGIN IMMEDIATE")
        try:
            async with self.conn.execute("PRAGMA table_info(policy_decisions)") as cursor:
                columns = {row["name"] for row in await cursor.fetchall()}
            for name, declaration in additions.items():
                if name not in columns:
                    # Identifiers and declarations are exclusively the constants above.
                    await self.conn.execute(
                        f"ALTER TABLE policy_decisions ADD COLUMN {name} {declaration}"
                    )
            async with self.conn.execute("PRAGMA table_info(sessions)") as cursor:
                session_columns = {row["name"] for row in await cursor.fetchall()}
            if "clue_catalog_id" not in session_columns:
                await self.conn.execute(
                    "ALTER TABLE sessions ADD COLUMN clue_catalog_id TEXT "
                    "REFERENCES clue_catalogs(catalog_id)"
                )
            async with self.conn.execute("PRAGMA table_info(async_jobs)") as cursor:
                job_columns = {row["name"] for row in await cursor.fetchall()}
            if "kind" not in job_columns:
                await self.conn.execute(
                    "ALTER TABLE async_jobs ADD COLUMN kind TEXT NOT NULL DEFAULT 'report_export' "
                    "CHECK (kind IN ('report_export','batch_review','diagnostic_snapshot','config_rebuild'))"
                )
            await self.conn.commit()
        except BaseException:
            await self.conn.rollback()
            raise

    async def close(self) -> None:
        if self._conn is not None:
            await self._conn.close()
            self._conn = None

    @property
    def conn(self) -> aiosqlite.Connection:
        if self._conn is None:
            raise RuntimeError("Database is not connected")
        return self._conn

    async def _write(self, sql: str, params: Iterable[Any]) -> aiosqlite.Cursor:
        async with self._lock:
            cur = await self.conn.execute(sql, tuple(params))
            await self.conn.commit()
            return cur

    async def execute(self, sql: str, params: Iterable[Any] = ()) -> int:
        return (await self._write(sql, params)).lastrowid or 0

    async def insert_if(self, sql: str, params: Iterable[Any]) -> int | None:
        """Conditional inserts must not report the connection's previous lastrowid."""
        cursor = await self._write(sql, params)
        return cursor.lastrowid if cursor.rowcount == 1 else None

    async def execute_count(self, sql: str, params: Iterable[Any] = ()) -> int:
        """Return the affected row count, including zero for conditional no-ops."""
        return (await self._write(sql, params)).rowcount

    async def executemany(self, sql: str, seq: Iterable[Iterable[Any]]) -> None:
        async with self._lock:
            await self.conn.executemany(sql, [tuple(p) for p in seq])
            await self.conn.commit()

    async def fetchone(self, sql: str, params: Iterable[Any] = ()) -> aiosqlite.Row | None:
        async with self._lock:
            cur = await self.conn.execute(sql, tuple(params))
            return await cur.fetchone()

    async def fetchall(self, sql: str, params: Iterable[Any] = ()) -> list[aiosqlite.Row]:
        async with self._lock:
            cur = await self.conn.execute(sql, tuple(params))
            return list(await cur.fetchall())
