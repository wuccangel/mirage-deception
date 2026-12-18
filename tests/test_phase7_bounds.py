"""Defensive client and configuration contracts; no provider traffic."""

import httpx
import pytest
from pydantic import ValidationError

from mirage.config.scenario import FrictionCfg, GatewayCfg
from mirage.config.settings import Settings
from mirage.core.events import EventBus
from mirage.core.http import RequestInfo
from mirage.core.review import ReviewSummary
from mirage.director.ai_strategist import AIStrategist
from mirage.engine.tier3_llm import OutboundAllowlistError, Tier3LLMClient, build_allowlisted_client


@pytest.mark.parametrize(
    "url",
    [
        "https://user:placeholder@provider.invalid/v1",
        "https://provider.invalid/v1?note=placeholder",
        "https://provider.invalid/v1#fragment",
        "invalid",
    ],
)
def test_invalid_provider_configuration_is_rejected_without_echo(url):
    with pytest.raises(ValueError, match="Invalid LLM base URL") as error:
        build_allowlisted_client(url, 1.0)
    assert url not in str(error.value)


async def test_provider_guard_pins_port_and_disables_ambient_proxy(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
    async with build_allowlisted_client("https://provider.invalid:8443/v1", 1.0) as client:
        assert not client.trust_env and not client.follow_redirects
        [guard] = client.event_hooks["request"]
        await guard(httpx.Request("POST", "https://provider.invalid:8443/v1/chat/completions"))
        for other in ("http://provider.invalid:8443", "https://provider.invalid:9443"):
            with pytest.raises(OutboundAllowlistError):
                await guard(httpx.Request("POST", other))


@pytest.mark.parametrize(
    "answer",
    [
        {"choices": []},
        {"choices": [{"message": {"content": "{}"}}], "usage": []},
        {"choices": [{"message": {"content": "{}"}}], "usage": {"total_tokens": -1}},
        {"choices": [{"message": {"content": "x" * 131073}}]},
    ],
)
async def test_malformed_tier3_replies_do_not_surface_as_errors(clock, answer):
    cfg = Settings(llm_enabled=True, llm_base_url="https://provider.invalid/v1", _env_file=None)
    transport = httpx.MockTransport(lambda req: httpx.Response(200, json=answer))
    async with httpx.AsyncClient(transport=transport) as client:
        provider = Tier3LLMClient(cfg, clock, EventBus(), client=client)
        request = RequestInfo("GET", "/", "", {}, "127.0.0.1")
        assert await provider.generate("s", request, "demo", {}) is None
        assert provider.total_tokens_used == 0


async def test_invalid_reviewer_result_does_not_crash_the_worker():
    cfg = Settings(_env_file=None, director_enabled=True, director_llm_enabled=True)

    async def malformed(summary):
        return "unexpected", -1

    advisor = AIStrategist(cfg, malformed)
    summary = ReviewSummary(mode="strict", consecutive_blocks=3, window_seconds=30)
    verdict = await advisor.advise("s", summary)
    assert verdict.fallback == "invalid" and advisor.charged_tokens == 256


@pytest.mark.parametrize(
    "invalid",
    [
        {"max_tarpit_delay_ms": -1},
        {"max_url_length": 0},
        {"body_sample_bytes": -1},
        {"llm_timeout_seconds": 0},
        {"llm_max_calls_per_session": -1},
    ],
)
def test_invalid_deployment_bounds(invalid):
    with pytest.raises(ValidationError):
        Settings(_env_file=None, **invalid)


def test_bad_scenario_never_produces_negative_delays_or_zero_division():
    with pytest.raises(ValidationError):
        GatewayCfg(score_half_life_seconds=0)
    with pytest.raises(ValidationError):
        FrictionCfg(max_delay_ms=-1)
