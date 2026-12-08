"""Fact Ledger: authoritative per-session record of dynamically invented facts."""

from __future__ import annotations

from mirage.storage.repos import FactRepo


class FactLedger:
    """Write-once (entity, attr) -> value store with in-memory read-through cache.

    First writer wins; every later caller gets the stored value back, which is
    what guarantees cross-endpoint consistency for invented details.
    """

    def __init__(self, repo: FactRepo, session_id: str) -> None:
        self._repo = repo
        self._sid = session_id
        self._cache: dict[tuple[str, str], str] = {}

    async def load(self) -> None:
        for f in await self._repo.all(self._sid):
            self._cache[(f["entity"], f["attr"])] = f["value"]

    def peek(self, entity: str, attr: str) -> str | None:
        return self._cache.get((entity, attr))

    async def get(self, entity: str, attr: str) -> str | None:
        if (entity, attr) in self._cache:
            return self._cache[(entity, attr)]
        v = await self._repo.get(self._sid, entity, attr)
        if v is not None:
            self._cache[(entity, attr)] = v
        return v

    async def establish(self, entity: str, attr: str, value: str, source: str) -> str:
        """Record a fact if new; return the authoritative value (maybe a prior one)."""
        key = (entity, attr)
        if key in self._cache:
            return self._cache[key]
        stored = await self._repo.put_if_absent(self._sid, entity, attr, value, source)
        self._cache[key] = stored
        return stored

    def snapshot(self) -> dict[str, dict[str, str]]:
        out: dict[str, dict[str, str]] = {}
        for (entity, attr), v in sorted(self._cache.items()):
            out.setdefault(entity, {})[attr] = v
        return out
