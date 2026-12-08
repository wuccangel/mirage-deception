"""Restricted query interface over virtual tables. No SQL engine ever sees user input."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from mirage.world.generator import BaseWorld


class SchemaError(Exception):
    pass


class UnknownTable(SchemaError):
    def __init__(self, table: str) -> None:
        super().__init__(f"relation '{table}' does not exist")
        self.table = table


class UnknownColumn(SchemaError):
    def __init__(self, table: str, column: str) -> None:
        super().__init__(f"column '{column}' of relation '{table}' does not exist")
        self.table = table
        self.column = column


@dataclass(slots=True)
class QueryResult:
    columns: list[str]
    rows: list[dict[str, Any]]
    total: int


class SchemaStore:
    """Equality-filtered, sorted, paginated select over BaseWorld tables + overrides."""

    MAX_LIMIT = 200

    def __init__(self, base: BaseWorld) -> None:
        self._base = base
        self._overrides: dict[tuple[str, int], dict[str, Any]] = {}

    def set_override(self, table: str, row_id: int, values: dict[str, Any]) -> None:
        self._overrides[(table, row_id)] = values

    def tables(self) -> list[str]:
        return self._base.table_names()

    def columns(self, table: str) -> list[str]:
        if table not in self._base.scenario.world.tables:
            raise UnknownTable(table)
        return self._base.table_columns(table)

    def count(self, table: str) -> int:
        if table not in self._base.scenario.world.tables:
            raise UnknownTable(table)
        return self._base.table_rowcount(table)

    def get_row(self, table: str, row_id: int) -> dict[str, Any] | None:
        total = self.count(table)
        if not 1 <= row_id <= total:
            return None
        row = self._base.row(table, row_id - 1)
        ov = self._overrides.get((table, row_id))
        return {**row, **ov} if ov else row

    def select(
        self,
        table: str,
        columns: list[str] | None = None,
        where: dict[str, Any] | None = None,
        order_by: str | None = None,
        desc: bool = False,
        limit: int = 50,
        offset: int = 0,
    ) -> QueryResult:
        all_cols = self.columns(table)
        cols = columns or all_cols
        for c in [*cols, *(where or {}), *([order_by] if order_by else [])]:
            if c not in all_cols:
                raise UnknownColumn(table, c)
        limit = max(0, min(limit, self.MAX_LIMIT))
        offset = max(0, offset)
        total_rows = self.count(table)
        rows: list[dict[str, Any]] = []
        for rid in range(1, total_rows + 1):
            row = self.get_row(table, rid)
            assert row is not None
            if where and any(str(row[k]) != str(v) for k, v in where.items()):
                continue
            rows.append(row)
        if order_by:
            rows.sort(key=lambda r: _sort_key(r[order_by]), reverse=desc)
        total = len(rows)
        page = rows[offset : offset + limit]
        return QueryResult(cols, [{c: r[c] for c in cols} for r in page], total)


def _sort_key(v: Any) -> tuple[int, Any]:
    try:
        return (0, float(v))
    except (TypeError, ValueError):
        return (1, str(v))
