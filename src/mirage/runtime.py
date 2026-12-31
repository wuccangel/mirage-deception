"""Runtime container: wires storage, world, engine, tarpit, gateway and telemetry together."""

from __future__ import annotations

import hashlib
import json
import uuid
from asyncio import Lock
from collections.abc import Mapping
from contextlib import AsyncExitStack

from mirage.config.scenario import Scenario, load_scenario
from mirage.config.settings import Settings
from mirage.core.clock import Clock, SystemClock
from mirage.core.events import EventBus
from mirage.core.types import ProtocolName
from mirage.director.service import Director
from mirage.engine.cache import ResponseCache
from mirage.engine.consistency import ConsistencyGuard
from mirage.engine.pipeline import ResponseEngine
from mirage.engine.tier1_templates import TemplateRenderer
from mirage.engine.tier3_llm import Tier3LLMClient
from mirage.gateway.service import GatewayService
from mirage.polymorphism.mapper import build_profile
from mirage.protocols.cloud_emu import CloudControlAdapter
from mirage.protocols.manager import ProtocolAdapter, ProtocolManager
from mirage.protocols.mcp_emu import McpAdapter
from mirage.protocols.memcached_emu import MemcachedAdapter
from mirage.protocols.mq_emu import MQAdapter
from mirage.protocols.pg_emu import PostgresAdapter
from mirage.protocols.redis_emu import RedisAdapter
from mirage.protocols.ssh_emu import SshAdapter
from mirage.storage.activity import ActivityRepo
from mirage.storage.clues import ClueRepo
from mirage.storage.db import Database
from mirage.storage.jobs import JobRepo
from mirage.storage.repos import (
    CanaryRepo,
    ChainProgressRepo,
    ClaimRepo,
    DeltaRepo,
    EvalRunRepo,
    EventRepo,
    FactRepo,
    GradeRepo,
    LLMCacheRepo,
    RequestRepo,
    SessionRepo,
)
from mirage.tarpit.async_jobs import AsyncJobs
from mirage.tarpit.chains import default_chains
from mirage.tarpit.orchestrator import TarpitOrchestrator
from mirage.telemetry.sink import EventSink
from mirage.world.view import WorldManager


class Runtime:
    def __init__(
        self,
        settings: Settings,
        scenario: Scenario | None = None,
        clock: Clock | None = None,
        *,
        protocol_adapters: Mapping[ProtocolName, ProtocolAdapter] | None = None,
    ) -> None:
        self._lifecycle_lock = Lock()
        self._running = False
        self.settings = settings
        raw_scenario = scenario or load_scenario(settings.scenario_path)
        resolved_poly = settings.resolve_polymorphism(
            raw_scenario.polymorphism, raw_scenario.world.base_seed
        )
        self.polymorphic_profile = build_profile(resolved_poly, raw_scenario)
        self.scenario = self.polymorphic_profile.apply_to_scenario(raw_scenario)
        protocol_cfg = settings.resolve_protocols(self.scenario.protocols)
        self.clock: Clock = clock or SystemClock()
        self.bus = EventBus()
        self.db = Database(settings.db_path)
        self.sessions = SessionRepo(self.db)
        self.clues = ClueRepo(self.db)
        self.requests = RequestRepo(self.db)
        self.deltas = DeltaRepo(self.db)
        self.facts = FactRepo(self.db)
        self.canaries = CanaryRepo(self.db)
        self.events = EventRepo(self.db)
        self.activity = ActivityRepo(self.db)
        self.chain_progress = ChainProgressRepo(self.db)
        self.llm_cache_repo = LLMCacheRepo(self.db)
        self._capture_id = uuid.uuid4().hex
        self.eval_runs = EvalRunRepo(self.db, self._run_context)
        self.claims = ClaimRepo(self.db)
        self.grades = GradeRepo(self.db)
        self.sink = EventSink(self.bus, self.events)
        self.jobs = AsyncJobs(self.scenario.async_jobs, JobRepo(self.db), self.clock, self.bus)
        self.worlds = WorldManager(
            self.scenario,
            self.clock,
            self.bus,
            self.facts,
            self.deltas,
            self.canaries,
            polymorphic_profile=self.polymorphic_profile,
        )
        self.response_cache = ResponseCache(self.llm_cache_repo, self.clock)
        self.templates = TemplateRenderer()
        self.guard = ConsistencyGuard()
        self.llm = Tier3LLMClient(settings, self.clock, self.bus)
        self.engine = ResponseEngine(
            self.templates,
            self.guard,
            self.response_cache,
            self.llm,
            self.clock,
            self.bus,
        )
        self.orchestrator = TarpitOrchestrator(
            self.scenario,
            self.chain_progress,
            self.engine,
            self.clock,
            self.bus,
            default_chains(),
        )
        self.gateway = GatewayService(
            settings,
            self.scenario,
            self.clock,
            self.bus,
            self.sessions,
            self.requests,
            self.canaries,
            self.worlds,
            orchestrator=self.orchestrator,
            engine=self.engine,
            eval_runs=self.eval_runs,
            jobs=self.jobs,
            polymorphic_profile=self.polymorphic_profile,
        )

        self.director = Director(
            settings, self.clock, self.bus, self.gateway.harden_session, self.llm.review_priority
        )
        self.protocols = ProtocolManager(
            protocol_cfg, self.clock, self.bus, self.gateway.protocol_world
        )
        if protocol_adapters is None:
            protocol_adapters = {
                ProtocolName.REDIS: RedisAdapter(),
                ProtocolName.MEMCACHED: MemcachedAdapter(),
                ProtocolName.MQ: MQAdapter(),
                ProtocolName.SSH: SshAdapter(),
                ProtocolName.POSTGRES: PostgresAdapter(),
                ProtocolName.CLOUD: CloudControlAdapter(),
                ProtocolName.MCP: McpAdapter(),
            }
        for name, adapter in protocol_adapters.items():
            self.protocols.register(name, adapter)

    def _run_context(self) -> dict[str, object]:
        """Persist only bounded provenance, never raw scenario data or provider settings."""
        scenario_json = json.dumps(
            self.scenario.model_dump(mode="json"), sort_keys=True, separators=(",", ":")
        )
        return {
            "capture_id": self._capture_id,
            "scenario_sha256": hashlib.sha256(scenario_json.encode()).hexdigest(),
            "enabled_chains": list(self.scenario.chains.enabled_ids()),
            "waf_mode": self.scenario.gateway.waf.mode,
            "protocols": [r["protocol"] for r in self.protocols.status() if r["running"]],
            "async_jobs": self.scenario.async_jobs.enabled,
            "director": self.settings.director_enabled,
            "auto_harden": self.settings.director_auto_harden,
            "model_review": self.settings.director_llm_enabled,
            "polymorphism": self.polymorphic_profile.provenance_summary(),
            "tier3": self.settings.llm_enabled,
            "event_drops": self.bus.dropped_count,
            "event_write_failures": self.sink.failed_events,
        }

    async def start(self) -> None:
        async with self._lifecycle_lock:
            if self._running:
                return
            try:
                await self.db.connect()
                eligible = {
                    str(row["protocol"])
                    for row in self.protocols.status()
                    if row["enabled"] and row["registered"]
                }
                catalog = self.orchestrator.clue_graph.catalog(
                    self.scenario.chains.enabled_ids(),
                    eligible,
                    self.scenario.clue_tracking_ttl_seconds,
                )
                self.sessions.clue_catalog_id = await self.clues.register(catalog)
                await self.jobs.cleanup()
                await self.worlds.load_canaries()
                self.sink.start()
                self.director.start()
                await self.protocols.start()
            except BaseException:
                await self._close_resources()
                raise
            self._running = True

    async def stop(self) -> None:
        async with self._lifecycle_lock:
            if not self._running:
                # The sink subscribes at construction, even before first startup.
                await self.sink.stop()
                return
            self._running = False
            await self._close_resources()

    async def _close_resources(self) -> None:
        # Stop event producers before the sink; close the DB even when teardown fails.
        async with AsyncExitStack() as cleanup:
            cleanup.push_async_callback(self.db.close)
            cleanup.push_async_callback(self.llm.close)
            cleanup.push_async_callback(self.sink.stop)
            cleanup.push_async_callback(self.director.stop)
            await self.protocols.stop()
