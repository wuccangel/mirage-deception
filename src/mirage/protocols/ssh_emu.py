"""Loopback read-only SSH bastion adapter backed by VirtualSshShell (Phase 11-A)."""

from __future__ import annotations

import asyncio
import logging

from mirage.protocols.base import Operation, ProtocolContext, ProtocolSession
from mirage.protocols.ssh_shell import VirtualSshShell
from mirage.protocols.stream import MAX_LINE, FrameError, read_line
from mirage.world.view import WorldView

log = logging.getLogger(__name__)
SSH_BANNER = b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n"


def _verify_ssh_secret(world: WorldView, secret: str) -> bool:
    if not secret:
        return False
    accepted = {
        world.canary_value("viewer_password"),
        world.canary_value("db_password"),
        world.canary_value("diag_env_canary"),
    }
    if secret in accepted:
        return True
    return world.match_readonly_service_canary(secret) is not None


class SshAdapter:
    """Bounded loopback SSH bastion simulator with zero external dependencies."""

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
            log.error("SshAdapter handler failed: %s", type(exc).__name__)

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
            writer.write(SSH_BANNER)
            await asyncio.wait_for(writer.drain(), timeout)

            # Accept optional client SSH banner before LOGIN line.
            first = await asyncio.wait_for(read_line(reader), timeout)
            line_text = first.decode("utf-8", errors="replace").strip()
            if line_text.startswith("SSH-"):
                second = await asyncio.wait_for(read_line(reader), timeout)
                line_text = second.decode("utf-8", errors="replace").strip()

            parts = line_text.split(None, 2)
            if len(parts) != 3 or parts[0].upper() != "LOGIN":
                writer.write(b"ERR PROTOCOL_ERROR expected: LOGIN <user> <secret>\r\n")
                await asyncio.wait_for(writer.drain(), timeout)
                return

            username = parts[1][:64]
            secret = parts[2]
            session: ProtocolSession = await context.connect(peer[0], canary_hit=secret)
            if not _verify_ssh_secret(session.world, secret):
                session.record(Operation.OTHER, ceiling_hit=True)
                writer.write(b"ERR AUTH_FAILED Permission denied (publickey,password).\r\n")
                await asyncio.wait_for(writer.drain(), timeout)
                return

            session.record(Operation.INFO)
            shell = VirtualSshShell(session.world, username)
            welcome = (
                f"OK {shell.hostname} ({session.world.base.scenario.persona.name}) "
                "restricted read-only bastion\r\n"
            )
            writer.write(welcome.encode("utf-8"))
            await asyncio.wait_for(writer.drain(), timeout)

            for _ in range(context.limits.max_commands):
                raw_cmd = await asyncio.wait_for(read_line(reader), timeout)
                cmd_text = raw_cmd.decode("utf-8", errors="replace").strip()
                res = await shell.execute(cmd_text)
                session.record(res.operation, ceiling_hit=res.ceiling_hit)
                encoded = res.output.encode("utf-8")
                # Frame each command reply with an explicit end marker for deterministic clients.
                writer.write(encoded + b"--END--\r\n")
                await asyncio.wait_for(writer.drain(), timeout)
                if res.close:
                    return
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
