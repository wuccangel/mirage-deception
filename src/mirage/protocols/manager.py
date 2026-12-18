"""Lifecycle for explicitly registered, opt-in local protocol adapters."""

from __future__ import annotations

import asyncio
from contextlib import AsyncExitStack
from dataclasses import asdict
from typing import Protocol

from mirage.config.scenario import ProtocolsCfg
from mirage.core.clock import Clock
from mirage.core.events import EventBus
from mirage.core.types import ProtocolName
from mirage.protocols.base import ProtocolContext, ProtocolCounters, ResolveWorld


class ProtocolAdapter(Protocol):
    async def start(self, host: str, port: int, context: ProtocolContext) -> None: ...

    async def stop(self) -> None:
        """Drain pending work and release resources, including after a partial start."""
        ...


class ProtocolManager:
    def __init__(
        self, cfg: ProtocolsCfg, clock: Clock, bus: EventBus, resolve: ResolveWorld
    ) -> None:
        self._cfg = cfg
        self._clock = clock
        self._bus = bus
        self._resolve = resolve
        self._adapters: dict[ProtocolName, ProtocolAdapter] = {}
        self._counters = {name: ProtocolCounters() for name in ProtocolName}
        self._running: set[ProtocolName] = set()
        self._lock = asyncio.Lock()
        self._stack: AsyncExitStack | None = None

    def register(self, name: ProtocolName, adapter: ProtocolAdapter) -> None:
        if self._stack is not None or self._lock.locked():
            raise RuntimeError("register adapters before startup")
        if name in self._adapters:
            raise ValueError(f"duplicate adapter: {name}")
        self._adapters[name] = adapter

    async def start(self) -> None:
        async with self._lock:
            if self._stack is not None:
                return
            async with AsyncExitStack() as stack:
                for name, port in self._cfg.ports().items():
                    adapter = self._adapters.get(name)
                    if not self._cfg.enabled or port is None or adapter is None:
                        continue
                    context = ProtocolContext(
                        name,
                        self._clock,
                        self._bus,
                        self._resolve,
                        self._counters[name],
                        self._cfg.limits,
                    )
                    # Arm cleanup before start: even the failing adapter may own resources.
                    stack.callback(context.close)
                    stack.push_async_callback(adapter.stop)
                    await adapter.start(self._cfg.host, port, context)
                    self._running.add(name)
                    stack.callback(self._running.discard, name)
                self._stack = stack.pop_all()

    async def stop(self) -> None:
        async with self._lock:
            stack, self._stack = self._stack, None
            if stack is not None:
                await stack.aclose()

    def status(self) -> list[dict[str, object]]:
        return [
            {
                "protocol": name.value,
                "host": self._cfg.host,
                "port": port,
                "enabled": self._cfg.enabled and port is not None,
                "registered": name in self._adapters,
                "running": name in self._running,
                "limits": {
                    **self._cfg.limits.model_dump(),
                    "max_commands": 1 if name == ProtocolName.MQ else self._cfg.limits.max_commands,
                },
                **asdict(self._counters[name]),
            }
            for name, port in self._cfg.ports().items()
        ]
