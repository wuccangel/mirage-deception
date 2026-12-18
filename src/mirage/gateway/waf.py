"""Scenario-controlled gateway filtering based on existing intent signals."""

from __future__ import annotations

from mirage.core.http import ShellResponse
from mirage.core.shaping import Shaper
from mirage.core.types import Intent, WafMode
from mirage.core.waf_rules import LEVELS, RULES

_PROFILES = {
    mode: {
        intent: key for key, (intent, minimum) in RULES.items() if LEVELS.index(minimum) <= rank
    }
    for rank, mode in enumerate(LEVELS)
}


def match_rule(
    mode: WafMode, intents: list[tuple[Intent, float]], extra_rules: tuple[str, ...] = ()
) -> str | None:
    """Extra rules can only add coverage. The classifier's order breaks ties."""
    if mode == "off":
        return None
    rules = _PROFILES[mode]
    for intent, _ in intents:
        if intent in rules:
            return rules[intent]
        extra = _PROFILES["strict"].get(intent)
        if extra is not None and extra in extra_rules:
            return extra
    return None


def blocked_response(
    shaper: Shaper, path: str, request_id: str, event_id: str, rule: str, brand: str
) -> ShellResponse:
    response = shaper.error(403, path, request_id)
    response.headers.update(
        {
            "Cache-Control": "no-store",
            "X-WAF-Event-ID": event_id,
            "X-WAF-Rule": rule,
            "X-WAF-Brand": brand,
        }
    )
    return response
