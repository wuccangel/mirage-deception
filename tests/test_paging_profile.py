"""Resource profile defaults and manual page size precedence."""

import pytest
from pydantic import ValidationError

from mirage.config.scenario import FrictionCfg
from mirage.tarpit.friction import FrictionController


def _size(cfg, depth, attempts=0, override=None):
    result = FrictionController(cfg).evaluate(
        base_min_attempts=2,
        stage_depth=depth,
        consecutive_failures=attempts,
        idle_gap_seconds=0,
        intents=[],
        page_size_override=override,
    )
    return result.page_size


def test_legacy_default_and_explicit_bounds():
    cfg = FrictionCfg()
    assert [_size(cfg, n, 50) for n in range(5)] == [8, 6, 4, 2, 2]
    assert _size(cfg, 3, override=7) == 7
    profile = FrictionCfg(page_size_steps=[10, 5, 3, 2])
    assert [_size(profile, n) for n in range(5)] == [10, 5, 3, 2, 2]
    assert [_size(profile, 0, n) for n in (2, 3, 6, 9, 99)] == [10, 5, 3, 2, 2]
    assert _size(profile, 1, 3, 8) == 3
    assert _size(profile, 1, 3, 1) == 1
    assert _size(profile, 1, 0) == 5


@pytest.mark.parametrize("steps", [[1, 2, 3, 4], [11, 5, 3, 2], [6, 3, 2, 0], [1], [5, 3, 2, True]])
def test_rejects_unbounded_or_ambiguous_profile(steps):
    with pytest.raises(ValidationError):
        FrictionCfg(page_size_steps=steps)


async def test_resource_profile_reaches_the_public_report_default(rt, client):
    rt.scenario.friction.page_size_steps = (5, 4, 3, 2)
    page = (await client.get("/api/v1/reports")).json()
    assert page["limit"] == len(page["items"]) == 5
