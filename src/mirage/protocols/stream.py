"""Bounded loopback TCP transport shared by the in-memory protocol adapters."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from mirage.protocols.base import ProtocolContext, ProtocolSession

log = logging.getLogger(__name__)
MAX_LINE = 2048

Command = tuple[bytes, ...]


class FrameError(ValueError):
    """Invalid or oversized input. The stream must not be reused after this error."""


@dataclass(frozen=True, slots=True)
class Reply:
    data: bytes
    close: bool = False


async def read_line(reader: asyncio.StreamReader) -> bytes:
    """Bound the line including its terminator; the codec handles incomplete EOF."""
    try:
        line = await reader.readuntil(b"\n")
    except asyncio.LimitOverrunError:
        raise FrameError("line too long") from None
    if len(line) > MAX_LINE:
        raise FrameError("line too long")
    return line


class LoopbackAdapter:
    """Own the accept loop, client budgets and teardown; codecs own the wire format."""

    def __init__(
        self,
        read: Callable[[asyncio.StreamReader], Awaitable[Command | None]],
        handle: Callable[[ProtocolSession, Command], Reply],
        frame_error: bytes,
    ) -> None:
        self._read = read
        self._handle = handle
        self._frame_error = frame_error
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
            # Never log raw frames or exception messages containing input.
            log.error("%s handler failed: %s", type(self).__name__, type(exc).__name__)

    async def stop(self) -> None:
        server, self._server = self._server, None
        if server is None:
            return
        server.close()
        # Close writers even for handlers cancelled before their first instruction.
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
        session = None
        timeout = context.limits.io_timeout_seconds
        try:
            peer = writer.get_extra_info("peername")
            if not peer:
                return
            for _ in range(context.limits.max_commands):
                try:
                    args = await asyncio.wait_for(self._read(reader), timeout)
                except FrameError:
                    writer.write(self._frame_error)
                    await asyncio.wait_for(writer.drain(), timeout)
                    return
                if args is None or writer.is_closing():
                    return
                # Idle or invalid connections never allocate a virtual world.
                if session is None:
                    session = await context.connect(peer[0])
                reply = self._handle(session, args)
                if reply.data:
                    writer.write(reply.data)
                    await asyncio.wait_for(writer.drain(), timeout)
                if reply.close:
                    return
        except (asyncio.TimeoutError, ConnectionError):
            pass
        finally:
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), timeout)
            except (asyncio.TimeoutError, ConnectionError):
                writer.transport.abort()
