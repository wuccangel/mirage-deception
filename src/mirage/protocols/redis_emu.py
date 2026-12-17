"""Read-only RESP2 simulation with a fixed public data projection."""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass

from mirage.protocols.base import Operation, ProtocolContext, ProtocolSession
from mirage.protocols.resp import MAX_LINE, FrameError, bulk, bulk_array, read_command

log = logging.getLogger(__name__)
MAX_CLIENTS = 32
MAX_COMMANDS = 128
IO_TIMEOUT = 5.0

_SERVER_INFO = b"# Server\r\nredis_version:7.2.0\r\nredis_mode:standalone\r\n"
_HEALTH = (b"status", b"ok", b"mode", b"read-only")
_ARITY = b"-ERR wrong number of arguments\r\n"
_WRONG_TYPE = b"-WRONGTYPE incompatible value type\r\n"
_DENIED = b"-NOPERM operation not permitted\r\n"


@dataclass(frozen=True, slots=True)
class Reply:
    data: bytes
    close: bool = False


def handle_command(session: ProtocolSession, args: tuple[bytes, ...]) -> Reply:
    """Dispatch validated frames without inspecting private data or echoing input."""
    command = args[0].upper()
    if command in (b"PING", b"QUIT", b"INFO"):
        session.record(Operation.INFO)
        if command == b"INFO":
            if len(args) == 1 or (len(args) == 2 and args[1].upper() == b"SERVER"):
                return Reply(bulk(_SERVER_INFO))
            return Reply(_ARITY if len(args) > 2 else bulk(b""))
        if len(args) != 1:
            return Reply(_ARITY)
        if command == b"QUIT":
            return Reply(b"+OK\r\n", close=True)
        return Reply(b"+PONG\r\n")

    if command in (b"GET", b"HGETALL"):
        session.record(Operation.READ)
        if len(args) != 2:
            return Reply(_ARITY)
        key = args[1]
        if command == b"GET":
            if key == b"public:health":
                return Reply(_WRONG_TYPE)
            if key == b"public:portal":
                name = session.world.base.scenario.persona.name
                return Reply(bulk(name[:256].encode("utf-8")))
            return Reply(bulk(None))
        if key == b"public:portal":
            return Reply(_WRONG_TYPE)
        return Reply(bulk_array(_HEALTH if key == b"public:health" else ()))

    # No general-purpose datastore, authentication, command execution or fallback.
    operation = Operation.WRITE if command in (b"SET", b"DEL", b"HSET") else Operation.OTHER
    session.record(operation, ceiling_hit=True)
    return Reply(_DENIED)


class RedisAdapter:
    """Loopback-only server. All accepted connections belong to this adapter."""

    def __init__(self) -> None:
        self._server: asyncio.Server | None = None
        self._clients: dict[asyncio.Task[None], asyncio.StreamWriter] = {}

    async def start(self, host: str, port: int, context: ProtocolContext) -> None:
        if host not in ("127.0.0.1", "::1"):
            raise ValueError("Redis simulation requires a loopback address")
        if self._server is not None:
            raise RuntimeError("Redis adapter already running")

        def accept(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            if self._server is None or len(self._clients) >= MAX_CLIENTS:
                writer.close()
                return
            task = asyncio.create_task(self._serve(reader, writer, context))
            self._clients[task] = writer
            task.add_done_callback(self._finished)

        self._server = await asyncio.start_server(
            accept, host, port, limit=MAX_LINE, backlog=MAX_CLIENTS, start_serving=False
        )
        await self._server.start_serving()

    def _finished(self, task: asyncio.Task[None]) -> None:
        self._clients.pop(task, None)
        if not task.cancelled() and (exc := task.exception()) is not None:
            # Never log raw frames or exception messages containing input.
            log.error("Redis simulation handler failed: %s", type(exc).__name__)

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
        try:
            peer = writer.get_extra_info("peername")
            if not peer:
                return
            for _ in range(MAX_COMMANDS):
                try:
                    args = await asyncio.wait_for(read_command(reader), IO_TIMEOUT)
                except FrameError:
                    writer.write(b"-ERR invalid protocol frame\r\n")
                    await asyncio.wait_for(writer.drain(), IO_TIMEOUT)
                    return
                if args is None or writer.is_closing():
                    return
                # Idle or invalid connections never allocate a virtual world.
                if session is None:
                    session = await context.connect(peer[0])
                reply = handle_command(session, args)
                writer.write(reply.data)
                await asyncio.wait_for(writer.drain(), IO_TIMEOUT)
                if reply.close:
                    return
        except (asyncio.TimeoutError, ConnectionError):
            pass
        finally:
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), IO_TIMEOUT)
            except (asyncio.TimeoutError, ConnectionError):
                writer.transport.abort()
