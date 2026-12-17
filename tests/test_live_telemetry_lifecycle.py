"""ASGI lifecycle checks with controlled input and output, no external listeners."""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from mirage.core.events import TelemetryEvent
from mirage.core.types import EventType
from mirage.dashboard.admin_app import create_admin_app


def _event(rt):
    return TelemetryEvent(ts=rt.clock.iso_now(), type=EventType.RESPONSE_SENT)


async def test_admin_exposes_failed_events_separately_from_queue_drops(rt, monkeypatch):
    async def fail_write(batch):
        raise RuntimeError("simulated repository outage")

    monkeypatch.setattr(rt.events, "add_many", fail_write)
    for _ in range(3):
        rt.bus.publish(_event(rt))
    await rt.sink.flush()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_admin_app(rt)),
        base_url="http://admin.test",
        headers={"Authorization": "Bearer test-token"},
    ) as admin:
        for path in ("/healthz", "/api/overview"):
            result = (await admin.get(path)).json()
            assert result["event_write_failures"] == 3
            assert result["event_drops"] == 0


@pytest.mark.parametrize("ending", ["disconnect", "cancel_idle", "cancel_sending"])
async def test_websocket_workers_are_joined_on_every_exit(rt, ending):
    app = create_admin_app(rt)
    subscribers = rt.bus.subscriber_count
    before = asyncio.all_tasks()
    incoming = asyncio.Queue()
    await incoming.put({"type": "websocket.connect"})
    await incoming.put({"type": "websocket.receive", "text": json.dumps({"token": "test-token"})})
    connected = asyncio.Event()
    sending = asyncio.Event()
    released = asyncio.Event()

    async def send(message):
        if message["type"] != "websocket.send":
            return
        frame = json.loads(message["text"])
        if frame["type"] == "ws.connected":
            assert frame["event_write_failures"] == 0
            connected.set()
        else:
            sending.set()
            try:
                await asyncio.Event().wait()
            finally:
                released.set()

    scope = {
        "type": "websocket",
        "path": "/ws/live",
        "query_string": b"",
        "headers": [],
        "scheme": "ws",
    }
    socket = asyncio.create_task(app(scope, incoming.get, send))
    try:
        await asyncio.wait_for(connected.wait(), 2)
        assert rt.bus.subscriber_count == subscribers + 1
        if ending != "cancel_idle":
            rt.bus.publish(_event(rt))
            await asyncio.wait_for(sending.wait(), 2)
        if ending == "disconnect":
            await incoming.put({"type": "websocket.disconnect", "code": 1000})
            await asyncio.wait_for(socket, 2)
        else:
            socket.cancel()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(socket, 2)
        assert released.is_set() == (ending != "cancel_idle")
        assert rt.bus.subscriber_count == subscribers
        assert not (asyncio.all_tasks() - before)
    finally:
        socket.cancel()
        await asyncio.gather(socket, return_exceptions=True)
