"""Runtime adapter lifecycle; test adapters perform no network or filesystem I/O."""

from __future__ import annotations

import asyncio

import pytest

from mirage.config.scenario import ProtocolLimits, ProtocolsCfg
from mirage.config.settings import Settings
from mirage.core.types import ProtocolName
from mirage.protocols.base import Operation
from mirage.runtime import Runtime


class StubAdapter:
    def __init__(self, calls, *, fail_start=False, fail_stop=False):
        self.calls = calls
        self.fail_start = fail_start
        self.fail_stop = fail_stop

    async def start(self, host, port, context):
        self.context = context
        self.calls.append(("start", context.name.value, host, port))
        if self.fail_start:
            raise RuntimeError("start failed")

    async def stop(self):
        self.calls.append(("stop", self.context.name.value))
        if self.fail_stop:
            raise RuntimeError("stop failed")


def _runtime(scenario, clock, enabled=True):
    return Runtime(
        Settings(db_path=":memory:", protocols_enabled=enabled, llm_enabled=False, _env_file=None),
        scenario,
        clock,
        protocol_adapters={},
    )


async def test_disabled_manager_skips_registered_adapters(scenario, clock):
    scenario.protocols = ProtocolsCfg(enabled=True)
    rt = _runtime(scenario, clock, enabled=False)
    calls = []
    rt.protocols.register(ProtocolName.MQ, StubAdapter(calls))
    await rt.start()
    try:
        assert all(not s["enabled"] and not s["running"] for s in rt.protocols.status())
    finally:
        await rt.stop()
    assert not calls


async def test_opt_in_and_registration_are_both_required(scenario, clock):
    limits = ProtocolLimits(max_clients=2, max_commands=8, io_timeout_seconds=0.5)
    scenario.protocols = ProtocolsCfg(redis_port=16379, memcached_port=None, limits=limits)
    rt = _runtime(scenario, clock)
    calls = []
    redis = StubAdapter(calls)
    rt.protocols.register(ProtocolName.REDIS, redis)
    rt.protocols.register(ProtocolName.MEMCACHED, StubAdapter(calls))
    with pytest.raises(ValueError, match="duplicate"):
        rt.protocols.register(ProtocolName.REDIS, redis)
    await rt.start()
    try:
        await rt.protocols.start()
        assert calls == [("start", "redis", "127.0.0.1", 16379)]
        with pytest.raises(RuntimeError, match="before startup"):
            rt.protocols.register(ProtocolName.MQ, StubAdapter(calls))
        session = await redis.context.connect("192.0.2.3")
        session.record(Operation.INFO)
        session.record(Operation.ADMIN, ceiling_hit=True)
        active, disabled, missing = rt.protocols.status()
        assert active["running"] and active["connections"] == 1
        assert active["limits"] == redis.context.limits.model_dump() == limits.model_dump()
        assert missing["limits"]["max_commands"] == 1
        assert (active["commands"], active["ceiling_hits"]) == (2, 1)
        assert not disabled["enabled"] and not disabled["running"]
        assert missing["enabled"] and not missing["registered"] and not missing["running"]
        await asyncio.gather(rt.protocols.stop(), rt.protocols.stop())
        with pytest.raises(RuntimeError, match="closed"):
            session.record(Operation.READ)
    finally:
        await rt.stop()
    assert calls[1:] == [("stop", "redis")]


@pytest.mark.parametrize("fail_start", [True, False])
async def test_partial_failure_unwinds_adapters_and_runtime(scenario, clock, fail_start):
    rt = _runtime(scenario, clock)
    calls = []
    rt.protocols.register(ProtocolName.REDIS, StubAdapter(calls))
    rt.protocols.register(
        ProtocolName.MQ, StubAdapter(calls, fail_start=fail_start, fail_stop=not fail_start)
    )
    if fail_start:
        with pytest.raises(RuntimeError, match="start failed"):
            await rt.start()
    else:
        await rt.start()
        with pytest.raises(RuntimeError, match="stop failed"):
            await rt.stop()
    assert calls[-2:] == [("stop", "mq"), ("stop", "redis")]
    assert not any(item["running"] for item in rt.protocols.status())
    assert rt.bus.subscriber_count == 0
    with pytest.raises(RuntimeError, match="not connected"):
        _ = rt.db.conn
