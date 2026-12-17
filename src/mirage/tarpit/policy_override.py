"""Bounded session policy snapshots. Expiry returns to the scenario, never an older row."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

from mirage.core.types import WafMode

_VERSION_MAX = 2**63 - 1


class PolicyConflict(Exception):
    """An operator is working from stale state or requested an expired decision."""


class PolicyValues(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, allow_inf_nan=False)

    # Required even for a reset: null inherits the scenario, "off" pins the mode.
    waf_mode: WafMode | None
    latency_multiplier: float = Field(default=1.0, ge=0.5, le=2.5)
    page_size_override: int | None = Field(default=None, ge=1, le=10)

    @model_validator(mode="after")
    def _reset_has_no_overrides(self) -> PolicyValues:
        if self.waf_mode is None and (
            self.latency_multiplier != 1.0 or self.page_size_override is not None
        ):
            raise ValueError("a scenario reset cannot include tuning overrides")
        return self


class SessionPolicyPatch(PolicyValues):
    ttl_seconds: int | None = Field(default=None, ge=1, le=86_400)
    expected_version: int | None = Field(default=None, ge=0, le=_VERSION_MAX)

    @model_validator(mode="after")
    def _validate_expiry(self) -> SessionPolicyPatch:
        if self.waf_mode is None and self.ttl_seconds is not None:
            raise ValueError("a scenario reset cannot expire")
        return self


class PolicyRollback(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    decision_id: int = Field(ge=1, le=_VERSION_MAX)
    expected_version: int = Field(ge=1, le=_VERSION_MAX)


def active_values(row: dict[str, Any] | None, now: datetime) -> PolicyValues:
    if row is None or (row["expires_at"] and datetime.fromisoformat(row["expires_at"]) <= now):
        return PolicyValues(waf_mode=None)
    return PolicyValues(
        waf_mode=row["waf_mode"],
        latency_multiplier=row["latency_multiplier"],
        page_size_override=row["page_size_override"],
    )
