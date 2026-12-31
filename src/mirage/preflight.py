"""Static checks for operator-selected P7 options; never bind, probe or connect."""

from __future__ import annotations

from typing import Any

from mirage.config.scenario import Scenario
from mirage.config.settings import DEFAULT_ADMIN_TOKEN, Settings
from mirage.core.types import DeploymentMode
from mirage.engine.tier3_llm import provider_origin
from mirage.polymorphism.mapper import build_profile
from mirage.polymorphism.stealth import RESERVED_REAL_PREFIXES


def inspect_configuration(settings: Settings, scenario: Scenario) -> dict[str, Any]:
    warnings: list[str] = []
    errors: list[str] = []
    if settings.mode != DeploymentMode.STANDALONE:
        errors.append("standalone mode is required")
    if settings.admin_token.strip() == DEFAULT_ADMIN_TOKEN:
        warnings.append("replace the default administrator token")
    if settings.target_host not in {"127.0.0.1", "::1", "localhost"}:
        warnings.append("the target is not restricted to loopback")
    if settings.admin_host not in {"127.0.0.1", "::1", "localhost"}:
        warnings.append("the console is not restricted to loopback")
    try:
        protocols = settings.resolve_protocols(scenario.protocols)
    except ValueError as exc:
        errors.append(str(exc))
        protocols = scenario.protocols.model_copy(update={"enabled": False})
    ports = {
        name.value: port
        for name, port in protocols.ports().items()
        if protocols.enabled and port is not None
    }
    if protocols.enabled and not ports:
        warnings.append("no protocol ports selected")
    review = settings.director_enabled and settings.director_llm_enabled
    harden = settings.director_enabled and settings.director_auto_harden
    if not settings.director_enabled and (
        settings.director_auto_harden or settings.director_llm_enabled
    ):
        warnings.append("director is disabled; its optional features are inactive")
    if harden and scenario.gateway.waf.mode not in ("permissive", "balanced"):
        warnings.append("scenario WAF mode is not eligible for automatic hardening")
    if review and (
        settings.director_max_calls == 0
        or settings.director_max_calls_per_session == 0
        or settings.director_token_budget < 256
    ):
        warnings.append("director model budget does not permit a call")
    models = settings.llm_enabled or review
    if models:
        try:
            provider_origin(settings.llm_base_url)
        except ValueError:
            errors.append("invalid model provider URL")
    try:
        resolved_poly = settings.resolve_polymorphism(
            scenario.polymorphism, scenario.world.base_seed
        )
        poly_profile = build_profile(resolved_poly, scenario)
        for prefix in poly_profile.stealth_prefixes:
            if any(prefix.startswith(res) or res.startswith(prefix) for res in RESERVED_REAL_PREFIXES):
                errors.append(f"stealth prefix '{prefix}' overlaps reserved provider prefix")
    except ValueError as exc:
        errors.append(str(exc))
        poly_profile = build_profile(scenario.polymorphism.model_copy(update={"enabled": False}), scenario)
    return {
        "enabled_chains": len(scenario.chains.enabled_ids()),
        "target_port": settings.target_port,
        "admin_port": settings.admin_port,
        "protocol_ports": ports,
        "protocol_limits": protocols.limits.model_dump(),
        "waf_mode": scenario.gateway.waf.mode,
        "additional_rule_count": len(scenario.gateway.waf.extra_rules),
        "async_jobs": scenario.async_jobs.model_dump(),
        "polymorphism": poly_profile.provenance_summary(),
        "clue_tracking_ttl_seconds": scenario.clue_tracking_ttl_seconds,
        "max_delay_ms": min(settings.max_tarpit_delay_ms, scenario.friction.max_delay_ms)
        if settings.realistic_latency_enabled
        else 0,
        "director_enabled": settings.director_enabled,
        "auto_harden": harden,
        "model_review": review,
        "tier3": settings.llm_enabled,
        "model_calls_enabled": models,
        "warnings": warnings,
        "errors": errors,
    }
