"""Scenario-controlled gateway filtering based on existing intent signals."""

from __future__ import annotations

from mirage.config.scenario import WafMode
from mirage.core.http import ShellResponse
from mirage.core.shaping import Shaper
from mirage.core.types import Intent

# Cumulative profiles. Rule identifiers are stable public references, not
# expressions or user data. Classification order breaks ties deterministically.
_PERMISSIVE = {
    Intent.SQL_EXTRACTION: "W101",
    Intent.XML_ENTITY_PROBE: "W102",
    Intent.CMDI_PROBE: "W103",
}
_BALANCED = {
    **_PERMISSIVE,
    Intent.PATH_TRAVERSAL: "W201",
    Intent.TEMPLATE_INJECTION: "W202",
    Intent.XSS_PROBE: "W203",
    Intent.SQL_STRUCTURE_PROBE: "W204",
    Intent.NOSQL_OPERATOR_PROBE: "W205",
}
_STRICT = {
    **_BALANCED,
    Intent.SQL_SYNTAX_PROBE: "W301",
    Intent.TOKEN_TAMPER: "W302",
    Intent.METADATA_EXPOSURE_PROBE: "W303",
    Intent.DESERIALIZATION_PROBE: "W304",
}
_PROFILES = {"off": {}, "permissive": _PERMISSIVE, "balanced": _BALANCED, "strict": _STRICT}


def match_rule(mode: WafMode, intents: list[tuple[Intent, float]]) -> str | None:
    rules = _PROFILES[mode]
    return next((rules[intent] for intent, _ in intents if intent in rules), None)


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
