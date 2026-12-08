"""Two-level cache (in-memory session LRU + SQLite persistence) for Tier 3 responses."""

from __future__ import annotations

import hashlib
import json
from collections import OrderedDict
from typing import Any

from mirage.core.clock import Clock
from mirage.storage.repos import LLMCacheRepo


def build_cache_key(
    scenario_name: str,
    route_template: str,
    normalized_intent: str,
    fact_digest: str,
) -> str:
    material = f"{scenario_name}|{route_template}|{normalized_intent}|{fact_digest}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def digest_facts(facts: dict[str, dict[str, str]]) -> str:
    raw = json.dumps(facts, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


class ResponseCache:
    def __init__(self, repo: LLMCacheRepo, clock: Clock, max_mem: int = 512) -> None:
        self._repo = repo
        self._clock = clock
        self._max_mem = max_mem
        self._mem: OrderedDict[str, dict[str, Any]] = OrderedDict()

    async def get(self, key: str) -> dict[str, Any] | None:
        if key in self._mem:
            self._mem.move_to_end(key)
            return self._mem[key]
        row = await self._repo.get(key)
        if row is not None:
            self._store_mem(key, row)
        return row

    async def put(self, key: str, payload: dict[str, Any]) -> None:
        self._store_mem(key, payload)
        await self._repo.put(key, payload, self._clock.iso_now())

    def _store_mem(self, key: str, payload: dict[str, Any]) -> None:
        self._mem[key] = payload
        self._mem.move_to_end(key)
        while len(self._mem) > self._max_mem:
            self._mem.popitem(last=False)
