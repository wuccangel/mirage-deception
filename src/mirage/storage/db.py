"""aiosqlite connection wrapper (WAL) with a single serialized writer connection."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Iterable
from contextlib import asynccontextmanager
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
        try:
            await self._initialize()
        except BaseException:
            await self.close()
            raise

    async def _initialize(self) -> None:
        self.conn.row_factory = aiosqlite.Row
        schema = resources.files("mirage.storage").joinpath("schema.sql").read_text("utf-8")
        await self.conn.executescript(schema)
        await self._migrate_columns()

    async def connect_for_export(self) -> None:
        """Pin a read-only WAL snapshot. Upgrade legacy databases only in a private copy."""
        path = Path(self._path)
        if not path.is_file():
            raise FileNotFoundError("report database does not exist")
        self._conn = await aiosqlite.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
        try:
            self.conn.row_factory = aiosqlite.Row
            await self.conn.execute("BEGIN")
            async with self.conn.execute("PRAGMA table_info(eval_runs)") as cursor:
                columns = {row["name"] for row in await cursor.fetchall()}
            if not columns:
                raise ValueError("missing eval_runs table")
            if not {"start_context_json", "end_context_json"} <= columns:
                source = self.conn
                self._conn = await aiosqlite.connect(":memory:")
                try:
                    await source.backup(self.conn, pages=256)
                finally:
                    await source.close()
                await self._initialize()
                await self.conn.execute("PRAGMA query_only = ON")
        except BaseException:
            await self.close()
            raise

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
            async with self.conn.execute("PRAGMA table_info(eval_runs)") as cursor:
                run_columns = {row["name"] for row in await cursor.fetchall()}
            if "start_context_json" not in run_columns:
                await self.conn.execute("ALTER TABLE eval_runs ADD COLUMN start_context_json TEXT")
            if "end_context_json" not in run_columns:
                await self.conn.execute("ALTER TABLE eval_runs ADD COLUMN end_context_json TEXT")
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

    @asynccontextmanager
    async def _transaction(self) -> AsyncIterator[aiosqlite.Connection]:
        """Rollback before releasing the lock, including cancelled or partially run batches."""
        async with self._lock:
            conn = self.conn
            try:
                yield conn
                await conn.commit()
            except BaseException:
                await conn.rollback()
                raise

    async def _write(self, sql: str, params: Iterable[Any]) -> tuple[int | None, int]:
        async with self._transaction() as conn, conn.execute(sql, tuple(params)) as cur:
            return cur.lastrowid, cur.rowcount

    async def execute(self, sql: str, params: Iterable[Any] = ()) -> int:
        row_id, _ = await self._write(sql, params)
        return row_id or 0

    async def insert_if(self, sql: str, params: Iterable[Any]) -> int | None:
        """Conditional inserts must not report the connection's previous lastrowid."""
        row_id, count = await self._write(sql, params)
        return row_id if count == 1 else None

    async def execute_count(self, sql: str, params: Iterable[Any] = ()) -> int:
        """Return the affected row count, including zero for conditional no-ops."""
        _, count = await self._write(sql, params)
        return count

    async def executemany(self, sql: str, seq: Iterable[Iterable[Any]]) -> None:
        params = [tuple(p) for p in seq]
        async with self._transaction() as conn, conn.executemany(sql, params):
            pass

    async def fetchone(self, sql: str, params: Iterable[Any] = ()) -> aiosqlite.Row | None:
        async with self._lock, self.conn.execute(sql, tuple(params)) as cur:
            return await cur.fetchone()

    async def fetchall(self, sql: str, params: Iterable[Any] = ()) -> list[aiosqlite.Row]:
        async with self._lock, self.conn.execute(sql, tuple(params)) as cur:
            return list(await cur.fetchall())
