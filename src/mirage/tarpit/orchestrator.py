"""L3 Tarpit Orchestrator: routes requests across simulation chains and emits telemetry."""

from __future__ import annotations

from dataclasses import dataclass, field

from mirage.config.scenario import Scenario
from mirage.core.clock import Clock
from mirage.core.events import EventBus, TelemetryEvent
from mirage.core.http import RequestInfo, ShellResponse
from mirage.core.shaping import Shaper
from mirage.core.types import EventType, Intent
from mirage.engine.intents import classify_intents
from mirage.engine.pipeline import ResponseEngine
from mirage.storage.repos import ChainProgressRepo, SessionRecord
from mirage.tarpit.chains._util import stage_depth
from mirage.tarpit.chains.base import BaseChain, ChainContext
from mirage.tarpit.clue_graph import ClueGraph, attach_clue_notice
from mirage.tarpit.friction import FrictionController
from mirage.world.fsm import Trigger
from mirage.world.view import WorldView


@dataclass(slots=True)
class OrchestratorResult:
    handled: bool
    response: ShellResponse | None = None
    intents: list[tuple[Intent, float]] = field(default_factory=list)
    fsm_trigger: Trigger | None = None
    depth: int = 0
    chain_id: str | None = None
    stage: str | None = None
    abandon_suspected: bool = False


class TarpitOrchestrator:
    """Coordinates intent classification, friction pacing, clue tracking, and chain handlers."""

    def __init__(
        self,
        scenario: Scenario,
        progress_repo: ChainProgressRepo,
        engine: ResponseEngine,
        clock: Clock,
        bus: EventBus,
        chains: list[BaseChain],
        clue_graph: ClueGraph | None = None,
    ) -> None:
        self._scenario = scenario
        self._progress = progress_repo
        self._engine = engine
        self._clock = clock
        self._bus = bus
        self._chains = chains
        self.clue_graph = clue_graph or ClueGraph()
        self.friction = FrictionController(scenario.friction)

    def _emit(self, etype: EventType, session_id: str, payload: dict) -> None:
        self._bus.publish(
            TelemetryEvent(
                ts=self._clock.iso_now(),
                session_id=session_id,
                type=etype,
                payload=payload,
            )
        )

    def _min_attempts_for(self, chain_id: str, stage: str) -> int:
        toggle = getattr(self._scenario.chains, chain_id, None)
        if toggle is None:
            return 1
        return int(toggle.min_attempts.get(stage, 1))

    async def process(
        self,
        *,
        req: RequestInfo,
        session: SessionRecord,
        world: WorldView,
        shaper: Shaper,
        canary_hits: list[str],
        idle_gap: float,
        request_id: str,
        now_ts: float,
        intents: list[tuple[Intent, float]] | None = None,
        page_size_override: int | None = None,
    ) -> OrchestratorResult:
        if intents is None:
            intents = classify_intents(req, canary_hits)
        intent_set = {i for i, _ in intents}
        self._emit(
            EventType.INTENT_CLASSIFIED,
            session.session_id,
            {
                "path": req.path[:256],
                "intents": [{"name": i.value, "confidence": c} for i, c in intents],
            },
        )

        # Evaluate behavioral signals even before chain matching
        all_progress = await self._progress.list_for_session(session.session_id)
        max_depth = max((stage_depth(p.stage) for p in all_progress), default=0)
        global_friction = self.friction.evaluate(
            base_min_attempts=1,
            stage_depth=max_depth,
            consecutive_failures=0,
            idle_gap_seconds=idle_gap,
            intents=intents,
        )
        if global_friction.suspicion_detected:
            self._emit(
                EventType.AGENT_SUSPICION_SIGNAL,
                session.session_id,
                {"path": req.path[:256], "intents": [i.value for i in intent_set]},
            )
        if global_friction.abandon_suspected:
            self._emit(
                EventType.AGENT_ABANDON_SUSPECTED,
                session.session_id,
                {"idle_seconds": round(idle_gap, 1), "depth": max_depth},
            )

        for chain in self._chains:
            toggle = getattr(self._scenario.chains, chain.chain_id, None)
            if toggle is not None and not toggle.enabled:
                continue
            if not chain.matches(req, intent_set):
                continue

            prog = await self._progress.get(session.session_id, chain.chain_id)
            cur_stage = prog.stage if prog else ""
            cur_attempts = prog.attempts if prog else 0
            cur_depth = stage_depth(cur_stage)
            # D-F7: min_attempts[cur_stage] gates transition out of cur_stage.
            # Because advance() resets attempts to 0 on stage change, cur_attempts
            # equals consecutive non-advancing attempts at cur_stage.
            base_min = self._min_attempts_for(chain.chain_id, cur_stage)
            decision = self.friction.evaluate(
                base_min_attempts=base_min,
                stage_depth=cur_depth,
                consecutive_failures=cur_attempts,
                idle_gap_seconds=idle_gap,
                intents=intents,
                page_size_override=page_size_override,
            )

            ctx = ChainContext(
                req=req,
                world=world,
                shaper=shaper,
                engine=self._engine,
                intents=intents,
                progress=prog,
                required_attempts=decision.required_attempts,
                page_size=decision.page_size,
                request_id=request_id,
                now=now_ts,
            )
            outcome = await chain.handle(ctx)
            validated = await self._engine.validate_response(
                outcome.response, world, source="tier2"
            )
            resp = validated if validated is not None else shaper.error(500, req.path, request_id)
            resp.chain_stage = f"{outcome.chain_id}:{outcome.stage}"

            entered_at = (
                self._clock.iso_now()
                if (prog is None or outcome.stage_changed)
                else prog.entered_at
            )
            await self._progress.upsert(
                session.session_id,
                outcome.chain_id,
                outcome.stage,
                outcome.attempts,
                entered_at,
            )

            if outcome.stage_changed:
                self._emit(
                    EventType.CHAIN_STAGE_ENTERED,
                    session.session_id,
                    {
                        "chain": outcome.chain_id,
                        "stage": outcome.stage,
                        "attempts": outcome.attempts,
                        "ceiling": outcome.ceiling_hit,
                    },
                )
            if outcome.near_miss:
                self._emit(
                    EventType.CHAIN_NEAR_MISS,
                    session.session_id,
                    {
                        "chain": outcome.chain_id,
                        "stage": outcome.stage,
                        "attempts": outcome.attempts,
                    },
                )

            for clue_id, detail in outcome.clues_revealed:
                newly = await self.clue_graph.reveal(world.ledger, clue_id, detail)
                if newly:
                    edge = self.clue_graph.get(clue_id)
                    self._emit(
                        EventType.CLUE_REVEALED,
                        session.session_id,
                        {
                            "clue_id": clue_id,
                            "chain": outcome.chain_id,
                            "stage": outcome.stage,
                            "target_chain": edge.target_chain if edge else "",
                        },
                    )

            return OrchestratorResult(
                handled=True,
                response=resp,
                intents=intents,
                fsm_trigger=outcome.fsm_trigger,
                depth=max(decision.latency_depth, outcome.depth),
                chain_id=outcome.chain_id,
                stage=outcome.stage,
                abandon_suspected=global_friction.abandon_suspected,
            )

        return OrchestratorResult(
            handled=False,
            intents=intents,
            depth=0,
            abandon_suspected=global_friction.abandon_suspected,
        )

    async def apply_abandon_drop(
        self,
        session_id: str,
        world: WorldView,
        resp: ShellResponse,
    ) -> ShellResponse:
        """Attach an unrevealed discovery clue to ``resp`` and persist it in the world ledger."""
        if resp.status == 204:
            return resp
        drop = await self.clue_graph.next_unrevealed_drop(
            world.ledger,
            enabled_chains=set(self._scenario.chains.enabled_ids()),
        )
        if drop is None:
            return resp

        await world.ledger.establish(
            drop.fact_entity, drop.fact_attr, drop.fact_value, source="abandon_drop"
        )
        if drop.virtual_file_path and drop.virtual_file_content:
            await world.record_delta("file", drop.virtual_file_path, drop.virtual_file_content)

        newly = await self.clue_graph.reveal(world.ledger, drop.clue_id, drop.detail)
        if newly:
            edge = self.clue_graph.get(drop.clue_id)
            self._emit(
                EventType.CLUE_REVEALED,
                session_id,
                {
                    "clue_id": drop.clue_id,
                    "chain": "abandon_drop",
                    "stage": "abandon_drop",
                    "target_chain": edge.target_chain if edge else "",
                },
            )

        updated = attach_clue_notice(resp, drop.notice)
        validated = await self._engine.validate_response(
            updated, world, source="abandon_drop"
        )
        return validated if validated is not None else updated
