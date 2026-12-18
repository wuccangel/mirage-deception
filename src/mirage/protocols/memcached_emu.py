"""Read-only Memcached text simulation. No backing cache or private data."""

from __future__ import annotations

import asyncio

from mirage.core.clues import PublicFact
from mirage.protocols.base import Operation, ProtocolSession
from mirage.protocols.stream import Command, FrameError, LoopbackAdapter, Reply, read_line

MAX_KEYS = 16
MAX_KEY_BYTES = 250
_VERSION = b"1.6.22"
_END = b"END\r\n"
_BAD_LINE = b"CLIENT_ERROR bad command line format\r\n"
_DENIED = b"SERVER_ERROR read-only\r\n"
_HEALTH = b"ok"


async def read_command(reader: asyncio.StreamReader) -> Command | None:
    """Read a single printable ASCII command line. Never consume a storage body."""
    try:
        line = await read_line(reader)
    except asyncio.IncompleteReadError as exc:
        if not exc.partial:
            return None
        raise FrameError("incomplete line") from None
    if not line.endswith(b"\r\n") or any(c < 32 or c > 126 for c in line[:-2]):
        raise FrameError("invalid text frame")
    args = line[:-2].split(maxsplit=MAX_KEYS + 1)
    if not args or len(args) > MAX_KEYS + 1:
        raise FrameError("invalid argument count")
    if args[0] in (b"get", b"gets") and (
        len(args) < 2 or any(len(key) > MAX_KEY_BYTES for key in args[1:])
    ):
        raise FrameError("invalid key list")
    return tuple(args)


def _get(session: ProtocolSession, args: Command) -> bytes:
    # Stable CAS identifiers refer only to these two immutable public entries.
    entries = {b"public:portal": (session.public_portal, b"1"), b"public:health": (_HEALTH, b"2")}
    chunks = []
    for key in args[1:]:
        item = entries.get(key)
        if item is None:
            continue
        value, cas = item
        suffix = b" " + cas if args[0] == b"gets" else b""
        chunks.append(b"VALUE %s 0 %d%s\r\n" % (key, len(value), suffix))
        chunks.extend((value, b"\r\n"))
    # One observation per returned projection, not per repeated key.
    if b"public:portal" in args[1:]:
        session.observe_public(PublicFact.PORTAL, entries[b"public:portal"][0])
    if b"public:health" in args[1:]:
        session.observe_public(PublicFact.HEALTH, _HEALTH)
    chunks.append(_END)
    return b"".join(chunks)


def handle_command(session: ProtocolSession, args: Command) -> Reply:
    cmd = args[0]
    if cmd in (b"get", b"gets"):
        session.record(Operation.READ)
        return Reply(_get(session, args))
    if cmd in (b"version", b"quit"):
        session.record(Operation.INFO)
        if len(args) != 1:
            return Reply(_BAD_LINE, close=True)
        if cmd == b"quit":
            return Reply(b"", close=True)
        return Reply(b"VERSION " + _VERSION + b"\r\n")
    if cmd == b"stats" and args[1:] in ((), (b"items",), (b"slabs",)):
        session.record(Operation.INFO)
        if len(args) == 1:
            size = len(session.public_portal) + len(_HEALTH)
            return Reply(
                b"STAT version %s\r\nSTAT curr_items 2\r\nSTAT bytes %d\r\n" % (_VERSION, size)
                + _END
            )
        if args[1] == b"items":
            return Reply(b"STAT items:1:number 2\r\n" + _END)
        return Reply(b"STAT 1:used_chunks 2\r\nSTAT active_slabs 1\r\n" + _END)

    # Unknown commands can carry a body. Terminate instead of interpreting that
    # body as another command in the pipeline.
    operation = Operation.OTHER
    if cmd in (b"set", b"add", b"delete", b"replace"):
        operation = Operation.WRITE
    elif cmd == b"flush_all":
        operation = Operation.ADMIN
    session.record(operation, ceiling_hit=True)
    return Reply(_DENIED, close=True)


class MemcachedAdapter(LoopbackAdapter):
    def __init__(self) -> None:
        super().__init__(read_command, handle_command, _BAD_LINE)
