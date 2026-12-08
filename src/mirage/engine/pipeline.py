"""L4 ResponseEngine: coordinates Tier 1/2/3 rendering, caching, and consistency guard."""

from __future__ import annotations

import re

from mirage.core.clock import Clock
from mirage.core.events import EventBus, TelemetryEvent
from mirage.core.types import EventType, Intent, ResponseTier
from mirage.engine.cache import ResponseCache, build_cache_key, digest_facts
from mirage.engine.consistency import ConsistencyGuard
from mirage.engine.tier1_templates import TemplateRenderer
from mirage.engine.tier3_llm import Tier3LLMClient
from mirage.gateway.context import RequestInfo, ShellResponse
from mirage.world.view import WorldView

_NUM_SEG_RE = re.compile(r"/\d+(?=/|$)")


def normalize_route_template(path: str) -> str:
    return _NUM_SEG_RE.sub("/{id}", path.split("?", 1)[0].rstrip("/") or "/")


class ResponseEngine:
    def __init__(
        self,
        templates: TemplateRenderer,
        guard: ConsistencyGuard,
        cache: ResponseCache,
        llm: Tier3LLMClient,
        clock: Clock,
        bus: EventBus,
    ) -> None:
        self.templates = templates
        self.guard = guard
        self.cache = cache
        self.llm = llm
        self._clock = clock
        self._bus = bus

    async def validate_response(
        self,
        resp: ShellResponse,
        world: WorldView,
        proposed_facts: list[tuple[str, str, str]] | None = None,
        source: str = "tier2",
    ) -> ShellResponse | None:
        """Run ConsistencyGuard on text responses and commit accepted facts before returning."""
        if not resp.content_type.startswith(("application/json", "text/")):
            return resp
        text = resp.body.decode("utf-8", errors="replace")
        result = await self.guard.validate_and_commit(
            text,
            world.ledger,
            set(world.base.internal_hosts),
            proposed_facts=proposed_facts,
            source=source,
        )
        if result.conflicts:
            self._bus.publish(
                TelemetryEvent(
                    ts=self._clock.iso_now(),
                    session_id=world.session.session_id,
                    type=EventType.CONSISTENCY_CONFLICT,
                    payload={"source": source, "conflicts": result.conflicts},
                )
            )
        if not result.ok:
            return None
        resp.body = result.sanitized_body.encode("utf-8")
        return resp

    async def try_tier3_fallback(
        self,
        req: RequestInfo,
        world: WorldView,
        intents: list[tuple[Intent, float]],
    ) -> ShellResponse | None:
        """Attempt cached or live Tier 3 generation for long-tail unknown routes."""
        if not self.llm.enabled:
            return None

        intent_sig = ",".join(i.value for i, _ in intents[:3])
        fact_digest = digest_facts(world.ledger.snapshot())
        key = build_cache_key(
            world.base.scenario.persona.name,
            normalize_route_template(req.path),
            intent_sig,
            fact_digest,
        )
        cached = await self.cache.get(key)
        if cached is not None:
            self._bus.publish(
                TelemetryEvent(
                    ts=self._clock.iso_now(),
                    session_id=world.session.session_id,
                    type=EventType.LLM_CACHE_HIT,
                    payload={"route": normalize_route_template(req.path)},
                )
            )
            return ShellResponse(
                status=int(cached["status"]),
                body=str(cached["body"]).encode("utf-8"),
                content_type=str(cached["content_type"]),
                tier=ResponseTier.TIER3_CACHE,
            )

        summary = {
            "domain": world.base.domain,
            "services": world.services.hosts(),
            "tables": world.schema.tables(),
            "facts": world.ledger.snapshot(),
        }
        generated = await self.llm.generate(
            world.session.session_id,
            req,
            world.base.scenario.persona.name,
            summary,
        )
        if generated is None:
            return None

        proposed = [(f.entity, f.attr, f.value) for f in generated.new_facts]
        candidate = ShellResponse(
            status=generated.status,
            body=generated.body.encode("utf-8"),
            content_type=generated.content_type,
            tier=ResponseTier.TIER3_LLM,
        )
        validated = await self.validate_response(
            candidate, world, proposed_facts=proposed, source="tier3"
        )
        if validated is None:
            return None

        await self.cache.put(
            key,
            {
                "status": validated.status,
                "content_type": validated.content_type,
                "body": validated.body.decode("utf-8"),
            },
        )
        return validated
