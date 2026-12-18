"""Non-invasive configuration preflight and safe CLI diagnostics."""

import json

import pytest
from conftest import SCENARIO

from mirage.__main__ import main


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MIRAGE_DB_PATH", str(tmp_path / "untouched.db"))
    monkeypatch.setenv("MIRAGE_SCENARIO_PATH", str(SCENARIO))
    monkeypatch.setenv("MIRAGE_ADMIN_TOKEN", "private-test-placeholder")
    monkeypatch.setenv("MIRAGE_LLM_API_KEY", "private-test-placeholder")
    monkeypatch.setenv("MIRAGE_LLM_ENABLED", "false")
    yield
    assert not (tmp_path / "untouched.db").exists()


def test_safe_summary_and_enabled_ports(monkeypatch, capsys):
    monkeypatch.setenv("MIRAGE_PROTOCOLS_ENABLED", "true")
    assert main(["check-p7", "--offline"]) == 0
    out = capsys.readouterr()
    assert "private-test-placeholder" not in out.out + out.err
    data = json.loads(out.out)
    assert data["protocol_ports"] == {"redis": 6379, "memcached": 11211, "mq": 15672}
    assert not data["model_calls_enabled"] and not data["errors"]
    assert data["enabled_chains"] == 10


def test_conflicting_listener_configuration_is_not_a_pass(monkeypatch, capsys):
    monkeypatch.setenv("MIRAGE_PROTOCOLS_ENABLED", "true")
    monkeypatch.setenv("MIRAGE_ADMIN_PORT", "6379")
    assert main(["check-p7"]) == 1
    assert "redis_port conflicts" in json.loads(capsys.readouterr().out)["errors"][0]


@pytest.mark.parametrize("model", ["tier3", "director"])
def test_offline_gate_checks_independent_switches(monkeypatch, capsys, model):
    if model == "director":
        monkeypatch.setenv("MIRAGE_DIRECTOR_ENABLED", "true")
        monkeypatch.setenv("MIRAGE_DIRECTOR_LLM_ENABLED", "true")
    else:
        monkeypatch.setenv("MIRAGE_LLM_ENABLED", "true")
    monkeypatch.setenv("MIRAGE_LLM_BASE_URL", "https://provider.invalid:8443/v1")
    assert main(["check-p7", "--offline"]) == 1
    output = capsys.readouterr().out
    assert "provider.invalid" not in output and "private-test-placeholder" not in output
    assert json.loads(output)["model_calls_enabled"]


def test_invalid_settings_never_echo_secrets(monkeypatch, capsys):
    monkeypatch.setenv("MIRAGE_TARGET_PORT", "9090")
    assert main(["check-p7"]) == 1
    err = capsys.readouterr().err
    assert "INVALID" in err and "private-test-placeholder" not in err
