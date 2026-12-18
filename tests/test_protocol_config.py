"""Opt-in protocol configuration and deployment port guards."""

import pytest
from pydantic import ValidationError

from mirage.config.scenario import ProtocolsCfg
from mirage.config.settings import Settings
from mirage.core.types import ProtocolName


def test_defaults_and_explicit_environment_override(scenario, monkeypatch):
    monkeypatch.delenv("MIRAGE_PROTOCOLS_ENABLED", raising=False)
    cfg = scenario.protocols
    assert not cfg.enabled and cfg.host == "127.0.0.1"
    assert cfg.ports() == {
        ProtocolName.REDIS: 6379,
        ProtocolName.MEMCACHED: 11211,
        ProtocolName.MQ: 15672,
    }
    enabled = ProtocolsCfg(enabled=True, mq_port=None)
    assert Settings(_env_file=None).resolve_protocols(enabled).enabled
    monkeypatch.setenv("MIRAGE_PROTOCOLS_ENABLED", "false")
    assert not Settings(_env_file=None).resolve_protocols(enabled).enabled
    monkeypatch.setenv("MIRAGE_PROTOCOLS_ENABLED", "true")
    assert Settings(_env_file=None).resolve_protocols(cfg).enabled
    assert enabled.enabled and not cfg.enabled


@pytest.mark.parametrize(
    "invalid",
    [
        {"host": "0.0.0.0"},
        {"redis_port": 0},
        {"memcached_port": 65536},
        {"mq_port": True},
        {"mq_port": 6379},
        {"unknown_port": 9000},
        {"limits": {"max_clients": 0}},
        {"limits": {"max_clients": 33}},
        {"limits": {"max_commands": True}},
        {"limits": {"max_commands": 129}},
        {"limits": {"io_timeout_seconds": 0}},
        {"limits": {"io_timeout_seconds": 6}},
    ],
)
def test_invalid_protocol_settings(invalid):
    with pytest.raises(ValidationError):
        ProtocolsCfg.model_validate(invalid)


@pytest.mark.parametrize("port", [8181, 9191])
def test_port_conflicts_only_when_enabled(port):
    settings = Settings(target_port=8181, admin_port=9191, protocols_enabled=None, _env_file=None)
    cfg = ProtocolsCfg(redis_port=port, mq_port=None, memcached_port=None)
    assert not settings.resolve_protocols(cfg).enabled
    settings.protocols_enabled = True
    with pytest.raises(ValueError, match="redis_port conflicts"):
        settings.resolve_protocols(cfg)
