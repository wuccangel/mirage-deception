"""Validated per-session controls. Only explicitly supported fields are accepted."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict

from mirage.core.types import WafMode


class SessionPolicyPatch(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    # Required even for a reset: null inherits the scenario, "off" pins the mode.
    waf_mode: WafMode | None
