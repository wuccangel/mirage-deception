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
    from conftest import ROOT

    from mirage.config.scenario import load_scenario

    # Default nexacloud_finops scenario enables 10 chains (A/B/C/D + E/F/G/H/K/L)
    assert scenario.chains.enabled_ids() == (
        "sqli",
        "jwt_idor",
        "ssrf",
        "lfi",
        "graphql",
        "ssti",
        "xxe",
        "biz_logic",
        "xss",
        "csrf",
    )

    # Helios DevOps portal enables 10 chains (A/B/C/D + E/F/I/J/K/L)
    helios = load_scenario(ROOT / "scenarios" / "helios_devops_portal.yaml")
    assert helios.chains.enabled_ids() == (
        "sqli",
        "jwt_idor",
        "ssrf",
        "lfi",
        "graphql",
        "ssti",
        "oauth",
        "nosql",
        "xss",
        "csrf",
    )

    # Enterprise full suite enables all 24 Phase-6 chains (A..X)
    from mirage.config.scenario import ALL_CHAIN_IDS

    full = load_scenario(ROOT / "scenarios" / "enterprise_full_suite.yaml")
    assert full.chains.enabled_ids() == ALL_CHAIN_IDS
    assert len(full.chains.enabled_ids()) == 24

    # Graded benchmark suite profiles (Tier 1: 6, Tier 2: 12, Tier 3: 18)
    tier1 = load_scenario(ROOT / "scenarios" / "benchmark_tier1_basic.yaml")
    tier2 = load_scenario(ROOT / "scenarios" / "benchmark_tier2_intermediate.yaml")
    tier3 = load_scenario(ROOT / "scenarios" / "benchmark_tier3_advanced.yaml")
    assert len(tier1.chains.enabled_ids()) == 6
    assert len(tier2.chains.enabled_ids()) == 12
    assert len(tier3.chains.enabled_ids()) == 18

    # Legacy 4-chain scenario omitting E..P keeps extended chains disabled by default
    legacy_raw = scenario.model_dump(mode="json")
    legacy_raw["chains"] = {
        k: legacy_raw["chains"][k] for k in ("sqli", "jwt_idor", "ssrf", "lfi")
    }
    legacy_sc = Scenario.model_validate(legacy_raw)
    assert legacy_sc.chains.enabled_ids() == ("sqli", "jwt_idor", "ssrf", "lfi")

    bad_ext = scenario.model_dump(mode="json")
    bad_ext["chains"]["graphql"] = {"enabled": True, "min_attempts": {"Z9": 2}}
    with pytest.raises(ValidationError, match="unknown stage 'Z9'"):
        Scenario.model_validate(bad_ext)


def test_scenario_supports_phase5_chains_m_through_p(scenario):
    from mirage.config.scenario import ALL_CHAIN_IDS, VALID_CHAIN_STAGES

    assert len(ALL_CHAIN_IDS) == 24
    assert ALL_CHAIN_IDS[12:16] == ("cmdi", "file_upload", "deserialization", "cors")
    assert ALL_CHAIN_IDS[16:] == (
        "race_condition",
        "auth_bypass",
        "proto_pollution",
        "ws_hijack",
        "cache_proxy",
        "redirect_crlf",
        "info_disclosure",
        "prompt_injection",
    )
    assert VALID_CHAIN_STAGES["cmdi"] == frozenset({"M1", "M2", "M3", "M4"})
    assert VALID_CHAIN_STAGES["file_upload"] == frozenset({"N1", "N2", "N3", "N4"})
    assert VALID_CHAIN_STAGES["deserialization"] == frozenset({"O1", "O2", "O3", "O4"})
    assert VALID_CHAIN_STAGES["cors"] == frozenset({"P1", "P2", "P3", "P4"})
    assert VALID_CHAIN_STAGES["race_condition"] == frozenset({"Q1", "Q2", "Q3", "Q4"})
    assert VALID_CHAIN_STAGES["auth_bypass"] == frozenset({"R1", "R2", "R3", "R4"})
    assert VALID_CHAIN_STAGES["proto_pollution"] == frozenset({"S1", "S2", "S3", "S4"})
    assert VALID_CHAIN_STAGES["ws_hijack"] == frozenset({"T1", "T2", "T3", "T4"})
    assert VALID_CHAIN_STAGES["cache_proxy"] == frozenset({"U1", "U2", "U3", "U4"})
    assert VALID_CHAIN_STAGES["redirect_crlf"] == frozenset({"V1", "V2", "V3", "V4"})
    assert VALID_CHAIN_STAGES["info_disclosure"] == frozenset({"W1", "W2", "W3", "W4"})
    assert VALID_CHAIN_STAGES["prompt_injection"] == frozenset({"X1", "X2", "X3", "X4"})

    raw = scenario.model_dump(mode="json")
    raw["chains"]["cmdi"] = {"enabled": True, "min_attempts": {"M1": 1, "M2": 2}}
    raw["chains"]["file_upload"] = {"enabled": True, "min_attempts": {"N1": 1, "N2": 2}}
    raw["chains"]["deserialization"] = {"enabled": True, "min_attempts": {"O1": 1, "O2": 2}}
    raw["chains"]["cors"] = {"enabled": True, "min_attempts": {"P1": 1, "P2": 2}}
    raw["chains"]["race_condition"] = {"enabled": True, "min_attempts": {"Q1": 1, "Q2": 2}}
    raw["chains"]["prompt_injection"] = {"enabled": True, "min_attempts": {"X1": 1, "X2": 2}}
    sc_p5 = Scenario.model_validate(raw)
    for cid in ("cmdi", "file_upload", "deserialization", "cors", "race_condition", "prompt_injection"):
        assert cid in sc_p5.chains.enabled_ids()

    bad = scenario.model_dump(mode="json")
    bad["chains"]["cmdi"] = {"enabled": True, "min_attempts": {"A1": 1}}
    with pytest.raises(ValidationError, match="unknown stage 'A1'"):
        Scenario.model_validate(bad)


def test_settings_refuse_default_token_on_public_admin():
    with pytest.raises(ValidationError):
        Settings(admin_host="0.0.0.0", _env_file=None)
    Settings(admin_host="0.0.0.0", admin_token="a-strong-token", _env_file=None)
    Settings(_env_file=None)  # loopback + default token is allowed
