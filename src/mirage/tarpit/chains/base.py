"""Base abstractions for the four multi-stage simulation chains (L3)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from mirage.core.types import Intent
from mirage.engine.pipeline import ResponseEngine
from mirage.gateway.context import RequestInfo, ShellResponse
from mirage.gateway.shaping import Shaper
from mirage.storage.repos import ChainProgressRecord
from mirage.world.fsm import Trigger
from mirage.world.view import WorldView


@dataclass(slots=True)
class ChainContext:
    req: RequestInfo
    world: WorldView
    shaper: Shaper
    engine: ResponseEngine
    intents: list[tuple[Intent, float]]
    progress: ChainProgressRecord | None
    required_attempts: int
    page_size: int
    request_id: str
    now: float

    @property
    def intent_set(self) -> set[Intent]:
        return {i for i, _ in self.intents}

    @property
    def current_stage(self) -> str:
        return self.progress.stage if self.progress else ""

    @property
    def current_attempts(self) -> int:
        return self.progress.attempts if self.progress else 0


@dataclass(slots=True)
class ChainOutcome:
    response: ShellResponse
    chain_id: str
    stage: str
    attempts: int
    stage_changed: bool = False
    near_miss: bool = False
    ceiling_hit: bool = False
    clues_revealed: list[tuple[str, str]] = field(default_factory=list)
    fsm_trigger: Trigger | None = None
    depth: int = 1


class BaseChain(ABC):
    chain_id: str = ""

    @abstractmethod
    def matches(self, req: RequestInfo, intents: set[Intent]) -> bool:
        """Return True if this chain owns the incoming request."""

    @abstractmethod
    async def handle(self, ctx: ChainContext) -> ChainOutcome:
        """Process the request within the virtual world and return a ChainOutcome."""
