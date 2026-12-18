"""Transport-independent protocol sessions with bounded, categorical telemetry."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from mirage.config.scenario import ProtocolLimits
from mirage.core.clock import Clock
from mirage.core.clues import PublicFact, public_observation
from mirage.core.compat import StrEnum
from mirage.core.events import EventBus, TelemetryEvent
from mirage.core.types import EventType, ProtocolName
from mirage.world.view import WorldView

ResolveWorld = Callable[[str, str | None], Awaitable[tuple[WorldView, str]]]


class Operation(StrEnum):
    INFO = "info"
    READ = "read"
    WRITE = "write"
    ADMIN = "admin"
    OTHER = "other"


@dataclass(slots=True)
class ProtocolCounters:
    connections: int = 0
    commands: int = 0
    ceiling_hits: int = 0


class ProtocolContext:
    """An adapter's context is valid for one start/stop cycle only."""

    def __init__(
        self,
        name: ProtocolName,
        clock: Clock,
        bus: EventBus,
        resolve: ResolveWorld,
        counters: ProtocolCounters,
        limits: ProtocolLimits | None = None,
    ) -> None:
        self.name = name
        self.limits = limits or ProtocolLimits()
        self._clock = clock
        self._bus = bus
        self._resolve = resolve
        self.counters = counters
        self._closed = False

    def close(self) -> None:
        self._closed = True

    def _check_active(self) -> None:
        if self._closed:
            raise RuntimeError("protocol context is closed")

    async def connect(self, client_ip: str, canary_hit: str | None = None) -> ProtocolSession:
        self._check_active()
        world, via = await self._resolve(client_ip, canary_hit)
        self._check_active()
        self.counters.connections += 1
        if via not in {"ip", "canary", "new", "protocol"}:
            via = "unknown"
        self._emit(world, EventType.PROTOCOL_CONNECTED, via=via)
        return ProtocolSession(self, world)

    def _emit(self, world: WorldView, kind: EventType, **fields: str | bool) -> None:
        self._bus.publish(
            TelemetryEvent(
                ts=self._clock.iso_now(),
                session_id=world.session.session_id,
                type=kind,
                payload={"protocol": self.name.value, "actor_id": world.session.actor_id, **fields},
            )
        )


@dataclass(frozen=True, slots=True)
class ProtocolSession:
    context: ProtocolContext
    world: WorldView

    @property
    def public_portal(self) -> bytes:
        """Bounded public label shared by the read-only cache projections."""
        return self.world.base.scenario.persona.name[:256].encode("utf-8")

    def observe_public(self, fact: PublicFact, value: bytes) -> None:
        self.context._check_active()
        self.context._emit(
            self.world,
            EventType.CLUE_OBSERVED,
            **public_observation(fact, self.context.name, value),
        )

    def record(self, operation: Operation, *, ceiling_hit: bool = False) -> None:
        """Adapters supply categories, never command text, arguments or secrets."""
        self.context._check_active()
        if not isinstance(operation, Operation) or not isinstance(ceiling_hit, bool):
            raise TypeError("expected an Operation and a boolean outcome")
        self.context.counters.commands += 1
        self.context._emit(
            self.world,
            EventType.PROTOCOL_COMMAND,
            operation=operation.value,
            ceiling_hit=ceiling_hit,
        )
        if ceiling_hit:
            self.context.counters.ceiling_hits += 1
            self.context._emit(
                self.world, EventType.PROTOCOL_CEILING_HIT, operation=operation.value
            )
