"""Closed data contract for optional out-of-band defensive review."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class ReviewSummary(BaseModel):
    """Only bounded counters and a local enum, no identifiers or request material."""

    model_config = ConfigDict(strict=True, extra="forbid", frozen=True)
    consecutive_blocks: int = Field(ge=3, le=20)
    window_seconds: int = Field(ge=10, le=600)
    mode: Literal["permissive", "balanced", "strict"]


class ReviewAdvice(BaseModel):
    """Model output can classify queue priority, never set policy or supply text."""

    model_config = ConfigDict(strict=True, extra="forbid", frozen=True)
    priority: Literal["review", "high"]
