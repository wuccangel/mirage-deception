"""Virtual job state machine and scenario validation."""

import pytest
from pydantic import ValidationError

from mirage.config.scenario import AsyncJobsCfg
from mirage.tarpit.async_jobs import progress_at


def test_default_jobs_disabled(scenario):
    assert not scenario.async_jobs.enabled
    assert scenario.async_jobs == AsyncJobsCfg()


@pytest.mark.parametrize(
    "invalid",
    [
        {"enabled": "true"},
        {"poll_interval_ms": 0},
        {"poll_interval_ms": True},
        {"max_per_session": 0},
        {"max_per_session": 101},
        {"ttl_seconds": 86401},
        {"ttl_seconds": 5, "poll_interval_ms": 1001},
        {"unsupported_field": True},
    ],
)
def test_invalid_job_config(invalid):
    with pytest.raises(ValidationError):
        AsyncJobsCfg.model_validate(invalid)


def test_progress_boundaries_and_finite_terminal_state():
    cfg = AsyncJobsCfg(ttl_seconds=5, poll_interval_ms=1000)
    for step, expected in enumerate(
        [
            ("queued", 10),
            ("collecting", 42),
            ("verifying", 79),
            ("awaiting_second_signoff", 96),
            ("blocked_by_policy", 96),
        ]
    ):
        result = progress_at(1000 * step, cfg.poll_interval_ms)
        assert (result.status, result.progress) == expected
        assert result.done == (step == 4)
        assert result.poll_after_ms == (0 if result.done else 1000)
    assert progress_at(999, 1000).poll_after_ms == 1
    assert progress_at(4000, 1000) == progress_at(999999, 1000)


def test_polling_frequency_does_not_change_progress_or_rewind_it():
    initial = progress_at(0, 1000)
    assert all(progress_at(0, 1000) == initial for _ in range(20))
    assert progress_at(-1, 1000) == initial
    assert progress_at(500, 1000, observed_step=2).status == "verifying"
    assert progress_at(0, 1000, observed_step=4).done
    with pytest.raises(ValueError):
        progress_at(100, 0)
