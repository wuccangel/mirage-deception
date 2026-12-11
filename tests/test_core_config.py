from __future__ import annotations

import asyncio

import pytest
import yaml
from pydantic import ValidationError

from mirage.config.scenario import Scenario
from mirage.config.settings import Settings
from mirage.core.clock import ManualClock
from mirage.core.events import EventBus, TelemetryEvent
from mirage.core.rng import DeterministicRNG
from mirage.core.types import EventType


def test_rng_is_deterministic_and_order_independent():
    a, b = DeterministicRNG(42), DeterministicRNG(42)
    a.derive("x", 1).random()  # touching another namespace must not matter
    assert a.derive("users", 5).random() == b.derive("users", 5).random()
    assert DeterministicRNG(43).derive("users", 5).random() != b.derive("users", 5).random()
    assert a.uuid_like("k") == b.uuid_like("k")


def test_manual_clock_advances():
    c = ManualClock()
    t0 = c.timestamp()
    c.advance(30)
    assert c.timestamp() == t0 + 30


async def test_event_bus_never_blocks_and_drops_oldest():
    bus = EventBus()
    q = bus.subscribe(maxsize=2)
    for i in range(5):
        bus.publish(TelemetryEvent(ts="t", type=EventType.REQUEST_RECEIVED, payload={"i": i}))
    assert bus.dropped_count == 3
    got = [(await q.get()).payload["i"], (await asyncio.wait_for(q.get(), 1)).payload["i"]]
    assert got == [3, 4]  # newest retained


def test_default_scenario_valid(scenario):
    assert scenario.world.users.count == 48
    assert "accounts" in scenario.world.tables


def test_scenario_rejects_bad_role_sum(scenario):
    raw = scenario.model_dump(mode="json")
    raw["world"]["users"]["roles"] = {"viewer": 1}
    with pytest.raises(ValidationError):
        Scenario.model_validate(raw)


def test_scenario_rejects_missing_accounts_table(scenario):
    raw = yaml.safe_load(yaml.safe_dump(scenario.model_dump(mode="json")))
    del raw["world"]["tables"]["accounts"]
    with pytest.raises(ValidationError):
        Scenario.model_validate(raw)


def test_scenario_rejects_unknown_keys(scenario):
    raw = scenario.model_dump(mode="json")
    raw["persona"]["bogus"] = 1
    with pytest.raises(ValidationError):
        Scenario.model_validate(raw)


def test_scenario_validates_chain_min_attempts(scenario):
    assert scenario.chains.sqli.min_attempts["A2"] == 3
    assert scenario.chains.lfi.min_attempts["D3"] == 2

    bad_stage = scenario.model_dump(mode="json")
    bad_stage["chains"]["sqli"]["min_attempts"]["B1"] = 2
    with pytest.raises(ValidationError, match="unknown stage 'B1'"):
        Scenario.model_validate(bad_stage)

    bad_count = scenario.model_dump(mode="json")
    bad_count["chains"]["lfi"]["min_attempts"]["D1"] = 0
    with pytest.raises(ValidationError, match="must be between 1 and 50"):
        Scenario.model_validate(bad_count)


def test_scenario_supports_extended_chains_e_through_l(scenario):
    # Legacy 4-chain scenario omits E..L so enabled_ids stays at the 4 baseline chains
    assert scenario.chains.enabled_ids() == ("sqli", "jwt_idor", "ssrf", "lfi")

    raw = scenario.model_dump(mode="json")
    raw["chains"]["graphql"] = {"enabled": True, "min_attempts": {"E1": 2, "E2": 2}}
    raw["chains"]["ssti"] = {"min_attempts": {"F1": 1}}
    raw["chains"]["biz_logic"] = {"enabled": True, "min_attempts": {"H2": 3}}
    raw["chains"]["xss"] = {"enabled": True, "min_attempts": {"K1": 2}}
    raw["chains"]["csrf"] = {"enabled": True, "min_attempts": {"L2": 2}}
    sc2 = Scenario.model_validate(raw)
    assert sc2.chains.enabled_ids() == (
        "sqli",
        "jwt_idor",
        "ssrf",
        "lfi",
        "graphql",
        "ssti",
        "biz_logic",
        "xss",
        "csrf",
    )

    bad_ext = scenario.model_dump(mode="json")
    bad_ext["chains"]["graphql"] = {"enabled": True, "min_attempts": {"Z9": 2}}
    with pytest.raises(ValidationError, match="unknown stage 'Z9'"):
        Scenario.model_validate(bad_ext)


def test_settings_refuse_default_token_on_public_admin():
    with pytest.raises(ValidationError):
        Settings(admin_host="0.0.0.0", _env_file=None)
    Settings(admin_host="0.0.0.0", admin_token="a-strong-token", _env_file=None)
    Settings(_env_file=None)  # loopback + default token is allowed
