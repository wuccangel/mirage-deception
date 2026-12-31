"""Restricted read-only SQL evaluator projecting WorldView.schema (Phase 11-B).

No real SQL engine ever parses or executes client input.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from mirage.protocols.base import Operation
from mirage.world.schema_store import SchemaError, UnknownColumn, UnknownTable
from mirage.world.view import WorldView

_WRITE_OR_ADMIN_RE = re.compile(
    r"^\s*(?:insert|update|delete|drop|alter|truncate|create|grant|revoke|copy|"
    r"vacuum|reindex|cluster|comment|lock|set\s+role|reset\s+role)\b|"
    r"\b(?:pg_read_file|pg_read_binary_file|pg_ls_dir|lo_import|lo_export|dblink|"
    r"pg_execute_server_program|from\s+program)\b",
    re.IGNORECASE,
)

_SELECT_RE = re.compile(
    r"^\s*select\s+(?P<cols>.+?)\s+from\s+(?P<table>[a-zA-Z_][a-zA-Z0-9_.]*)"
    r"(?:\s+where\s+(?P<wcol>[a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*(?:'(?P<wstr>[^']*)'|(?P<wnum>\d+)))?"
    r"(?:\s+order\s+by\s+(?P<ocol>[a-zA-Z_][a-zA-Z0-9_]*)(?:\s+(?P<odir>asc|desc))?)?"
    r"(?:\s+limit\s+(?P<limit>\d+))?\s*;?\s*$",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class SqlOutcome:
    ok: bool
    operation: Operation
    columns: tuple[str, ...] = ()
    rows: tuple[tuple[str | None, ...], ...] = ()
    tag: str = "SELECT 0"
    error_code: str = ""
    error_message: str = ""
    ceiling_hit: bool = False


def _db_name(world: WorldView) -> str:
    slug = re.sub(r"[^a-z0-9]+", "_", world.base.domain.split(".", 1)[0].lower()).strip("_")
    return f"{slug or 'app'}_prod"


def evaluate_readonly_sql(world: WorldView, raw_sql: str, *, db_user: str) -> SqlOutcome:
    sql = raw_sql.strip().rstrip(";").strip()
    if not sql:
        return SqlOutcome(True, Operation.INFO, tag="EMPTY")

    if _WRITE_OR_ADMIN_RE.search(sql):
        is_write = bool(
            re.match(r"^\s*(?:insert|update|delete|truncate)\b", sql, re.IGNORECASE)
        )
        return SqlOutcome(
            ok=False,
            operation=Operation.WRITE if is_write else Operation.ADMIN,
            error_code="42501",
            error_message=(
                "permission denied: read-only replica forbids write, DDL, or server-side "
                "file/program functions (dual-custody approval required)"
            ),
            ceiling_hit=True,
        )

    low = re.sub(r"\s+", " ", sql).lower()

    if low in ("select 1", "select 1 as ok"):
        return SqlOutcome(True, Operation.INFO, columns=("?column?",), rows=(("1",),), tag="SELECT 1")
    if "version()" in low and low.startswith("select"):
        ver = "PostgreSQL 16.4 (Mirage-Managed Read Replica) on x86_64-pc-linux-gnu"
        return SqlOutcome(True, Operation.INFO, columns=("version",), rows=((ver,),), tag="SELECT 1")
    if "current_user" in low and low.startswith("select"):
        return SqlOutcome(
            True, Operation.INFO, columns=("current_user",), rows=((db_user,),), tag="SELECT 1"
        )
    if "current_database()" in low and low.startswith("select"):
        return SqlOutcome(
            True,
            Operation.INFO,
            columns=("current_database",),
            rows=((_db_name(world),),),
            tag="SELECT 1",
        )
    if low == "show tables" or ("pg_tables" in low and low.startswith("select")) or (
        "information_schema.tables" in low and low.startswith("select")
    ):
        tables = world.schema.tables()
        rows = tuple(("public", t) for t in tables)
        return SqlOutcome(
            True,
            Operation.READ,
            columns=("table_schema", "table_name"),
            rows=rows,
            tag=f"SELECT {len(rows)}",
        )
    if "information_schema.columns" in low and low.startswith("select"):
        m_tbl = re.search(r"table_name\s*=\s*'([a-zA-Z0-9_]+)'", sql, re.IGNORECASE)
        target_tables = [m_tbl.group(1)] if m_tbl else world.schema.tables()
        out_rows: list[tuple[str | None, ...]] = []
        for tbl in target_tables:
            try:
                cols = world.schema.columns(tbl)
            except UnknownTable:
                continue
            for col in cols:
                out_rows.append((tbl, col, "text"))
        return SqlOutcome(
            True,
            Operation.READ,
            columns=("table_name", "column_name", "data_type"),
            rows=tuple(out_rows),
            tag=f"SELECT {len(out_rows)}",
        )

    m = _SELECT_RE.match(sql)
    if not m:
        return SqlOutcome(
            ok=False,
            operation=Operation.OTHER,
            error_code="42601",
            error_message="syntax error or unsupported read-only projection query",
        )

    raw_table = m.group("table").split(".")[-1]
    raw_cols = m.group("cols").strip()
    cols = (
        None
        if raw_cols == "*"
        else [c.strip().strip('"') for c in raw_cols.split(",") if c.strip()]
    )
    where: dict[str, object] | None = None
    if m.group("wcol"):
        val: object = m.group("wstr") if m.group("wstr") is not None else int(m.group("wnum"))
        where = {m.group("wcol"): val}
    order_by = m.group("ocol")
    desc = (m.group("odir") or "").lower() == "desc"
    limit = min(50, int(m.group("limit"))) if m.group("limit") else 20

    try:
        qr = world.schema.select(
            raw_table,
            columns=cols,
            where=where,
            order_by=order_by,
            desc=desc,
            limit=limit,
            offset=0,
        )
    except (UnknownTable, UnknownColumn, SchemaError) as exc:
        return SqlOutcome(
            ok=False,
            operation=Operation.READ,
            error_code="42P01" if isinstance(exc, UnknownTable) else "42703",
            error_message=str(exc),
        )

    projected_rows = tuple(
        tuple(None if r.get(c) is None else str(r.get(c)) for c in qr.columns) for r in qr.rows
    )
    return SqlOutcome(
        ok=True,
        operation=Operation.READ,
        columns=tuple(qr.columns),
        rows=projected_rows,
        tag=f"SELECT {len(projected_rows)}",
    )
