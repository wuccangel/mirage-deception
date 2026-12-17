from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest

from mirage.config.scenario import load_scenario
from mirage.config.settings import Settings
from mirage.core.clock import ManualClock
from mirage.gateway.target_app import create_target_app
from mirage.runtime import Runtime

ROOT = Path(__file__).resolve().parents[1]
SCENARIO = ROOT / "scenarios" / "nexacloud_finops.yaml"


@pytest.fixture(autouse=True)
def isolate_protocol_environment(monkeypatch):
    # Individual listener tests opt in explicitly and use temporary loopback ports.
    monkeypatch.delenv("MIRAGE_PROTOCOLS_ENABLED", raising=False)
    monkeypatch.delenv("MIRAGE_DIRECTOR_ENABLED", raising=False)
    monkeypatch.delenv("MIRAGE_DIRECTOR_AUTO_HARDEN", raising=False)
    monkeypatch.delenv("MIRAGE_DIRECTOR_LLM_ENABLED", raising=False)


@pytest.fixture
def scenario():
    return load_scenario(SCENARIO)


@pytest.fixture
def clock() -> ManualClock:
    return ManualClock()


@pytest.fixture
async def rt(tmp_path, clock, scenario) -> AsyncIterator[Runtime]:
    settings = Settings(
        db_path=tmp_path / "mirage.db",
        scenario_path=SCENARIO,
        realistic_latency_enabled=False,
        admin_token="test-token",
        _env_file=None,
    )
    runtime = Runtime(settings, scenario, clock)
    await runtime.start()
    yield runtime
    await runtime.stop()


def make_client(rt: Runtime, ip: str = "203.0.113.5", ua: str = "python-httpx/0.29") -> httpx.AsyncClient:
    transport = httpx.ASGITransport(app=create_target_app(rt), client=(ip, 40000))
    return httpx.AsyncClient(
        transport=transport, base_url="http://mirage.test", headers={"user-agent": ua}
    )


@pytest.fixture
async def client(rt) -> AsyncIterator[httpx.AsyncClient]:
    async with make_client(rt) as c:
        yield c
