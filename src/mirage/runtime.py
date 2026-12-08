"""Runtime container: wires storage, world, gateway and telemetry together."""

from __future__ import annotations

from mirage.config.scenario import Scenario, load_scenario
from mirage.config.settings import Settings
from mirage.core.clock import Clock, SystemClock
from mirage.core.events import EventBus
from mirage.gateway.service import GatewayService
from mirage.storage.db import Database
from mirage.storage.repos import (
    CanaryRepo,
    DeltaRepo,
    EventRepo,
    FactRepo,
    RequestRepo,
    SessionRepo,
)
from mirage.telemetry.sink import EventSink
from mirage.world.view import WorldManager


class Runtime:
    def __init__(
        self, settings: Settings, scenario: Scenario | None = None, clock: Clock | None = None
    ) -> None:
        self.settings = settings
        self.scenario = scenario or load_scenario(settings.scenario_path)
        self.clock: Clock = clock or SystemClock()
        self.bus = EventBus()
        self.db = Database(settings.db_path)
        self.sessions = SessionRepo(self.db)
        self.requests = RequestRepo(self.db)
        self.deltas = DeltaRepo(self.db)
        self.facts = FactRepo(self.db)
        self.canaries = CanaryRepo(self.db)
        self.events = EventRepo(self.db)
        self.sink = EventSink(self.bus, self.events)
        self.worlds = WorldManager(
            self.scenario, self.clock, self.bus, self.facts, self.deltas, self.canaries
        )
        self.gateway = GatewayService(
            settings, self.scenario, self.clock, self.bus, self.sessions, self.requests,
            self.canaries, self.worlds,
        )

    async def start(self) -> None:
        await self.db.connect()
        await self.worlds.load_canaries()
        self.sink.start()

    async def stop(self) -> None:
        await self.sink.stop()
        await self.db.close()
