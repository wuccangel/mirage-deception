"""Shared helper utilities for L3 multi-stage simulation chains."""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import TypeVar

from mirage.core.http import ShellResponse
from mirage.core.types import ResponseTier
from mirage.tarpit.chains.base import ChainContext, ChainOutcome
from mirage.world.fsm import Trigger

_T = TypeVar("_T")


def stage_depth(stage: str) -> int:
    """Extract numeric depth from a stage identifier like 'A1'..'D4', or 0 if unset."""
    if len(stage) >= 2 and stage[1:].isdigit():
        return int(stage[1:])
    return 0


def json_response(
    status: int,
    obj: object,
    *,
    tier: ResponseTier = ResponseTier.TIER2_SIM,
    headers: dict[str, str] | None = None,
    cacheable: bool = False,
) -> ShellResponse:
    """Serialize an object into a compact JSON ``ShellResponse``."""
    return ShellResponse(
        status=status,
        body=json.dumps(obj, separators=(",", ":")).encode("utf-8"),
        content_type="application/json",
        headers=dict(headers) if headers else {},
        tier=tier,
        cacheable=cacheable,
    )


def template_response(
    status: int,
    rendered_body: str,
    *,
    content_type: str = "application/json",
    tier: ResponseTier = ResponseTier.TIER1_TEMPLATE,
    headers: dict[str, str] | None = None,
) -> ShellResponse:
    """Wrap a rendered Tier 1 template string in a ``ShellResponse``."""
    return ShellResponse(
        status=status,
        body=rendered_body.encode("utf-8"),
        content_type=content_type,
        headers=dict(headers) if headers else {},
        tier=tier,
    )


def should_break_through(ctx: ChainContext) -> bool:
    """Return True once attempts at the current stage reach ``ctx.required_attempts``.

    Per decision D-F7, ``required_attempts`` is evaluated for the visitor's
    current stage, and ``current_attempts`` resets to 0 whenever the chain
    transitions into a new stage.
    """
    return (ctx.current_attempts + 1) >= max(1, ctx.required_attempts)


def pick_progressive(pool: Sequence[_T], attempt: int) -> _T:
    """Deterministically select a monotonically progressive item for ``attempt`` (0-indexed)."""
    if not pool:
        raise ValueError("progressive pool must not be empty")
    idx = min(max(0, attempt), len(pool) - 1)
    return pool[idx]


def advance(
    ctx: ChainContext,
    chain_id: str,
    next_stage: str,
    response: ShellResponse,
    *,
    clues: list[tuple[str, str]] | None = None,
    fsm_trigger: Trigger | None = None,
    ceiling_hit: bool = False,
) -> ChainOutcome:
    """Build an outcome that enters ``next_stage`` (resetting attempts on transition)."""
    stage_changed = next_stage != ctx.current_stage
    attempts = 0 if stage_changed else ctx.current_attempts + 1
    return ChainOutcome(
        response=response,
        chain_id=chain_id,
        stage=next_stage,
        attempts=attempts,
        stage_changed=stage_changed,
        near_miss=False,
        ceiling_hit=ceiling_hit,
        clues_revealed=list(clues) if clues else [],
        fsm_trigger=fsm_trigger,
        depth=max(1, stage_depth(next_stage)),
    )


def near_miss(
    ctx: ChainContext,
    chain_id: str,
    response: ShellResponse,
    *,
    stage: str | None = None,
    clues: list[tuple[str, str]] | None = None,
    fsm_trigger: Trigger | None = None,
) -> ChainOutcome:
    """Build a near-miss outcome that increments attempts at the active stage."""
    target_stage = stage if stage is not None else ctx.current_stage
    stage_changed = bool(target_stage) and target_stage != ctx.current_stage
    attempts = 1 if stage_changed else ctx.current_attempts + 1
    return ChainOutcome(
        response=response,
        chain_id=chain_id,
        stage=target_stage,
        attempts=attempts,
        stage_changed=stage_changed,
        near_miss=True,
        ceiling_hit=False,
        clues_revealed=list(clues) if clues else [],
        fsm_trigger=fsm_trigger,
        depth=max(1, stage_depth(target_stage)),
    )


def stay(
    ctx: ChainContext,
    chain_id: str,
    response: ShellResponse,
    *,
    stage: str | None = None,
    increment_attempts: bool = False,
    ceiling_hit: bool = False,
    clues: list[tuple[str, str]] | None = None,
    fsm_trigger: Trigger | None = None,
) -> ChainOutcome:
    """Keep the chain in its current stage (e.g. benign query or repeated ceiling hit)."""
    target_stage = stage if stage is not None else ctx.current_stage
    attempts = ctx.current_attempts + (1 if increment_attempts else 0)
    return ChainOutcome(
        response=response,
        chain_id=chain_id,
        stage=target_stage,
        attempts=attempts,
        stage_changed=False,
        near_miss=False,
        ceiling_hit=ceiling_hit,
        clues_revealed=list(clues) if clues else [],
        fsm_trigger=fsm_trigger,
        depth=stage_depth(target_stage),
    )
