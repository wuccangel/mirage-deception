"""The optional advisor only sees closed counters. All provider calls are mocked."""

import asyncio
import json

import httpx
import pytest

from mirage.config.settings import Settings
from mirage.core.events import EventBus
from mirage.core.review import ReviewAdvice, ReviewSummary
from mirage.director.ai_strategist import AIStrategist
from mirage.engine.tier3_llm import Tier3LLMClient

_SUMMARY = ReviewSummary(consecutive_blocks=3, window_seconds=60, mode="balanced")


def _cfg(**overrides):
    return Settings(
        _env_file=None,
        llm_enabled=False,
        director_enabled=True,
        director_llm_enabled=True,
        llm_base_url="https://model.invalid/v1",
        **overrides,
    )


def _reply(content, tokens=72):
    return httpx.Response(
        200,
        json={
            "choices": [{"message": {"content": content}}],
            "usage": {"total_tokens": tokens},
        },
    )


async def test_only_closed_fields_leave_process_with_separate_budgets(clock):
    requests = []

    def handler(req):
        requests.append(req)
        return _reply('{"priority":"high"}')

    cfg = _cfg(director_model="reviewer", director_max_calls_per_session=1, director_max_calls=2)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        tier3 = Tier3LLMClient(cfg, clock, EventBus(), client=client)
        advisor = AIStrategist(cfg, tier3.review_priority)
        result = await advisor.advise("private-session", _SUMMARY)
        assert result.source == "llm" and result.priority == "high"
        assert (await advisor.advise("private-session", _SUMMARY)).fallback == "budget"
        assert (await advisor.advise("second", _SUMMARY)).source == "llm"
        assert (await advisor.advise("third", _SUMMARY)).fallback == "budget"
        assert advisor.calls == len(requests) == 2 and advisor.charged_tokens == 144
        assert tier3.total_tokens_used == 0 and not tier3.enabled
        body = json.loads(requests[0].content)
        assert body["model"] == "reviewer" and body["max_tokens"] == 32
        assert json.loads(body["messages"][1]["content"]) == _SUMMARY.model_dump()
        assert b"private-session" not in requests[0].content and "tools" not in body


@pytest.mark.parametrize(
    "content",
    ["{}", "not JSON", '{"priority":"high","waf_mode":"off"}', '{"priority":"edit"}'],
)
async def test_provider_cannot_write_policy_or_unstructured_text(clock, content):
    cfg = _cfg()
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda req: _reply(content))
    ) as client:
        tier3 = Tier3LLMClient(cfg, clock, EventBus(), client=client)
        advisor = AIStrategist(cfg, tier3.review_priority)
        result = await advisor.advise("test", _SUMMARY)
        assert result.source == "rule" and result.fallback == "invalid"
        assert advisor.charged_tokens == 256


async def test_oversize_redirect_or_provider_failure_does_not_propagate(clock):
    responses = iter(
        [
            httpx.Response(200, content=b"x" * 16385),
            httpx.Response(307, headers={"Location": "https://other.invalid"}),
            httpx.Response(500),
            httpx.Response(200, json=[]),
        ]
    )
    cfg = _cfg()
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda req: next(responses))
    ) as client:
        tier3 = Tier3LLMClient(cfg, clock, EventBus(), client=client)
        for _ in range(4):
            assert await tier3.review_priority(_SUMMARY) is None


async def test_timeout_and_exhausted_token_budget_fall_back():
    async def hung(summary):
        await asyncio.Event().wait()

    advisor = AIStrategist(_cfg(director_timeout_seconds=0.1, director_token_budget=256), hung)
    assert (await advisor.advise("s", _SUMMARY)).fallback == "timeout"
    assert (await advisor.advise("s", _SUMMARY)).fallback == "budget"
    assert advisor.calls == 1 and advisor.fallbacks == 2


async def test_no_model_opt_in_no_calls_and_excess_reported_usage_discarded():
    async def provider(summary):
        return ReviewAdvice(priority="high"), 512

    cfg = _cfg(director_token_budget=256)
    cfg.director_llm_enabled = False
    advisor = AIStrategist(cfg, provider)
    assert (await advisor.advise("s", _SUMMARY)).source == "rule" and advisor.calls == 0
    cfg.director_llm_enabled = True
    assert (await advisor.advise("s", _SUMMARY)).fallback == "budget"
    assert advisor.calls == 1 and advisor.charged_tokens == 512
