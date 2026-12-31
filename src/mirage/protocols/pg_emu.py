"""Loopback read-only PostgreSQL v3 protocol adapter backed by WorldView.schema (Phase 11-B)."""

from __future__ import annotations

import asyncio
import logging

from mirage.protocols.base import Operation, ProtocolContext, ProtocolSession
from mirage.protocols.pg_wire import (
    SSL_REQUEST_CODE,
    auth_cleartext_password,
    auth_ok,
    command_complete,
    data_row,
    error_response,
    parameter_status,
    read_frontend_message,
    read_startup,
    ready_for_query,
    row_description,
)
from mirage.protocols.sql_eval import evaluate_readonly_sql
from mirage.protocols.stream import MAX_LINE, FrameError
from mirage.world.view import WorldView

log = logging.getLogger(__name__)


def _verify_pg_password(world: WorldView, password: str) -> bool:
    if not password:
        return False
    if password == world.canary_value("db_password"):
        return True
    return world.match_readonly_service_canary(password) is not None


class PostgresAdapter:
    """Bounded loopback PostgreSQL v3 read-only replica simulator."""

    def __init__(self) -> None:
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
            log.error("PostgresAdapter handler failed: %s", type(exc).__name__)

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
            code, params = await asyncio.wait_for(read_startup(reader), timeout)
            if code == SSL_REQUEST_CODE:
                writer.write(b"N")
                await asyncio.wait_for(writer.drain(), timeout)
                code, params = await asyncio.wait_for(read_startup(reader), timeout)

            db_user = (params.get("user") or "finops_app")[:64]
            writer.write(auth_cleartext_password())
            await asyncio.wait_for(writer.drain(), timeout)

            auth_msg = await asyncio.wait_for(read_frontend_message(reader), timeout)
            if auth_msg is None or auth_msg[0] != b"p":
                writer.write(error_response("08P01", "expected password authentication message"))
                await asyncio.wait_for(writer.drain(), timeout)
                return

            password = auth_msg[1].rstrip(b"\x00").decode("utf-8", errors="replace")
            session: ProtocolSession = await context.connect(peer[0], canary_hit=password)
            if not _verify_pg_password(session.world, password):
                session.record(Operation.OTHER, ceiling_hit=True)
                writer.write(
                    error_response("28P01", f'password authentication failed for user "{db_user}"', "FATAL")
                )
                await asyncio.wait_for(writer.drain(), timeout)
                return

            session.record(Operation.INFO)
            writer.write(
                auth_ok()
                + parameter_status("server_version", "16.4")
                + parameter_status("client_encoding", "UTF8")
                + parameter_status("default_transaction_read_only", "on")
                + ready_for_query()
            )
            await asyncio.wait_for(writer.drain(), timeout)

            for _ in range(context.limits.max_commands):
                msg = await asyncio.wait_for(read_frontend_message(reader), timeout)
                if msg is None or msg[0] == b"X":
                    return
                mtype, payload = msg
                if mtype != b"Q":
                    session.record(Operation.OTHER)
                    writer.write(
                        error_response("0A000", "extended query protocol not enabled on read replica")
                        + ready_for_query()
                    )
                    await asyncio.wait_for(writer.drain(), timeout)
                    continue
                sql = payload.rstrip(b"\x00").decode("utf-8", errors="replace")
                res = evaluate_readonly_sql(session.world, sql, db_user=db_user)
                session.record(res.operation, ceiling_hit=res.ceiling_hit)
                if not res.ok:
                    writer.write(error_response(res.error_code or "42000", res.error_message) + ready_for_query())
                else:
                    frames = bytearray()
                    if res.columns:
                        frames.extend(row_description(res.columns))
                        for row in res.rows:
                            frames.extend(data_row(row))
                    frames.extend(command_complete(res.tag))
                    frames.extend(ready_for_query())
                    writer.write(bytes(frames))
                await asyncio.wait_for(writer.drain(), timeout)
        except (
            asyncio.TimeoutError,
            asyncio.IncompleteReadError,
            ConnectionError,
            FrameError,
            RuntimeError,
        ):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except ConnectionError:
                pass
