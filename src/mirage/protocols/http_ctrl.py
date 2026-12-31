"""Bounded loopback HTTP transport for virtual Cloud/K8s and MCP control planes (Phase 11-C)."""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from http import HTTPStatus

import h11

from mirage.protocols.base import ProtocolContext
from mirage.protocols.stream import MAX_LINE, FrameError, Reply, read_line

log = logging.getLogger(__name__)
MAX_HEADER_BYTES = 8192
MAX_BODY_BYTES = 8192
MAX_HEADERS = 32


@dataclass(frozen=True, slots=True)
class ControlHttpRequest:
    method: str
    path: str
    headers: dict[str, str]
    body: bytes


ControlHandler = Callable[[ProtocolContext, str, ControlHttpRequest], Awaitable[Reply]]


def json_http_reply(
    status: HTTPStatus,
    data: object,
    *,
    head: bool = False,
    allow: str | None = None,
) -> Reply:
    body = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    headers = (
        f"HTTP/1.1 {status.value} {status.phrase}\r\n"
        "Content-Type: application/json; charset=utf-8\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Cache-Control: no-store\r\n"
        "X-Content-Type-Options: nosniff\r\n"
        "Connection: close\r\n"
    )
    if allow:
        headers += f"Allow: {allow}\r\n"
    return Reply((headers + "\r\n").encode("ascii") + (b"" if head else body), close=True)


async def read_http_control_request(reader: asyncio.StreamReader) -> ControlHttpRequest | None:
    head = bytearray()
    try:
        for _ in range(MAX_HEADERS + 2):
            line = await read_line(reader)
            if not line.endswith(b"\r\n") or line.startswith((b" ", b"\t")):
                raise FrameError("invalid HTTP line")
            if len(head) + len(line) > MAX_HEADER_BYTES:
                raise FrameError("HTTP headers too large")
            head.extend(line)
            if line == b"\r\n":
                break
        else:
            raise FrameError("too many HTTP headers")
    except asyncio.IncompleteReadError as exc:
        if not head and not exc.partial:
            return None
        raise FrameError("incomplete HTTP request") from None

    parser = h11.Connection(h11.SERVER, max_incomplete_event_size=MAX_HEADER_BYTES)
    try:
        parser.receive_data(bytes(head))
        req = parser.next_event()
    except h11.RemoteProtocolError:
        raise FrameError("invalid HTTP request") from None
    if not isinstance(req, h11.Request) or req.http_version not in (b"1.0", b"1.1"):
        raise FrameError("unsupported HTTP request")
    if not req.target.startswith(b"/") or req.target.startswith(b"//"):
        raise FrameError("expected origin-form target")

    hdrs: dict[str, str] = {}
    content_length = 0
    for name, value in req.headers:
        k = name.decode("latin-1").lower()
        v = value.decode("latin-1")[:512]
        if k in ("transfer-encoding", "upgrade", "expect"):
            raise FrameError("unsupported HTTP framing")
        if k == "content-length":
            if not v.isdigit():
                raise FrameError("invalid content-length")
            content_length = int(v)
            if content_length > MAX_BODY_BYTES:
                raise FrameError("request body too large")
        hdrs[k] = v

    body = b""
    if content_length > 0:
        try:
            body = await reader.readexactly(content_length)
        except asyncio.IncompleteReadError:
            raise FrameError("incomplete HTTP body") from None

    method = req.method.decode("ascii", errors="replace").upper()
    path = req.target.partition(b"?")[0].decode("utf-8", errors="replace")
    return ControlHttpRequest(method=method, path=path, headers=hdrs, body=body)


class HttpControlAdapter:
    """Single-request-per-connection loopback HTTP control plane adapter."""

    def __init__(self, handler: ControlHandler) -> None:
        self._handler = handler
        self._server: asyncio.Server | None = None
        self._clients: dict[asyncio.Task[None], asyncio.StreamWriter] = {}

    async def start(self, host: str, port: int, context: ProtocolContext) -> None:
        if host not in ("127.0.0.1", "::1"):
            raise ValueError("Protocol simulation requires a loopback address")
        if self._server is not None:
            raise RuntimeError("Protocol adapter already running")

        def accept(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            if self._server is None or len(self._clients) >= context.limits.max_clients:
                writer.close()
                return
            task = asyncio.create_task(self._serve(reader, writer, context))
            self._clients[task] = writer
            task.add_done_callback(self._finished)

        self._server = await asyncio.start_server(
            accept,
            host,
            port,
            limit=MAX_LINE,
            backlog=context.limits.max_clients,
            start_serving=False,
        )
        await self._server.start_serving()

    def _finished(self, task: asyncio.Task[None]) -> None:
        self._clients.pop(task, None)
        if not task.cancelled() and (exc := task.exception()) is not None:
            log.error("HttpControlAdapter handler failed: %s", type(exc).__name__)

    async def stop(self) -> None:
        server, self._server = self._server, None
        if server is None:
            return
        server.close()
        clients = list(self._clients.items())
        for task, writer in clients:
            writer.close()
            task.cancel()
        await asyncio.gather(*(task for task, _ in clients), return_exceptions=True)
        await server.wait_closed()

    async def _serve(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        context: ProtocolContext,
    ) -> None:
        timeout = context.limits.io_timeout_seconds
        try:
            peer = writer.get_extra_info("peername")
            if not peer:
                return
            try:
                req = await asyncio.wait_for(read_http_control_request(reader), timeout)
            except FrameError:
                err = json_http_reply(HTTPStatus.BAD_REQUEST, {"error": "bad_request"})
                writer.write(err.data)
                await asyncio.wait_for(writer.drain(), timeout)
                return
            if req is None or writer.is_closing():
                return
            reply = await self._handler(context, peer[0], req)
            writer.write(reply.data)
            await asyncio.wait_for(writer.drain(), timeout)
        except (asyncio.TimeoutError, ConnectionError, RuntimeError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except ConnectionError:
                pass
