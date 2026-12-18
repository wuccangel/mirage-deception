"""Real-time WebSocket event stream (``WS /ws/live``) with slow-consumer backpressure (P3-C2)."""

from __future__ import annotations

import asyncio
import json
from typing import TYPE_CHECKING

from fastapi import FastAPI, WebSocket, WebSocketDisconnect

from mirage.core.clues import observation_labels
from mirage.core.types import EventType
from mirage.dashboard.auth import extract_ws_token, verify_token

if TYPE_CHECKING:
    from mirage.runtime import Runtime

_WS_QUEUE_MAXSIZE = 256
_FIRST_FRAME_AUTH_TIMEOUT_S = 5.0


def register_ws_routes(app: FastAPI, rt: Runtime) -> None:
    """Register ``WS /ws/live`` on ``app`` backed by ``rt.bus``."""
    expected = rt.settings.admin_token

    @app.websocket("/ws/live")
    async def ws_live(websocket: WebSocket) -> None:
        token = extract_ws_token(websocket)
        await websocket.accept()

        if token is None:
            try:
                raw = await asyncio.wait_for(
                    websocket.receive_text(), timeout=_FIRST_FRAME_AUTH_TIMEOUT_S
                )
                msg = json.loads(raw)
                if isinstance(msg, dict) and isinstance(msg.get("token"), str):
                    token = msg["token"]
            except (asyncio.TimeoutError, WebSocketDisconnect, ValueError):
                await websocket.close(code=4401, reason="unauthorized")
                return

        if not verify_token(token, expected):
            await websocket.close(code=4401, reason="unauthorized")
            return

        queue = rt.bus.subscribe(maxsize=_WS_QUEUE_MAXSIZE)
        try:
            await websocket.send_json(
                {
                    "type": "ws.connected",
                    "event_drops": rt.bus.dropped_count,
                    "event_write_failures": rt.sink.failed_events,
                }
            )

            async def _drain_incoming() -> None:
                try:
                    while True:
                        await websocket.receive_text()
                except WebSocketDisconnect:
                    return

            async def _send_events() -> None:
                while True:
                    ev = await queue.get()
                    await websocket.send_json(
                        {
                            "event_id": ev.event_id,
                            "session_id": ev.session_id,
                            "ts": ev.ts,
                            "type": ev.type.value,
                            "payload": (
                                observation_labels(ev.payload)
                                if ev.type == EventType.CLUE_OBSERVED
                                else ev.payload
                            ),
                        }
                    )

            # Both directions belong to this socket, even if the ASGI task itself
            # is cancelled while a queue read or a slow network send is pending.
            workers = (
                asyncio.create_task(_drain_incoming(), name="mirage-ws-reader"),
                asyncio.create_task(_send_events(), name="mirage-ws-sender"),
            )
            try:
                done, _ = await asyncio.wait(workers, return_when=asyncio.FIRST_COMPLETED)
                for task in done:
                    task.result()
            finally:
                for task in workers:
                    task.cancel()
                await asyncio.gather(*workers, return_exceptions=True)
        except WebSocketDisconnect:
            return
        finally:
            rt.bus.unsubscribe(queue)
