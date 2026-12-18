"""Read-only RESP2 simulation with a fixed public data projection."""

from __future__ import annotations

from mirage.core.clues import PublicFact
from mirage.protocols.base import Operation, ProtocolSession
from mirage.protocols.resp import bulk, bulk_array, read_command
from mirage.protocols.stream import LoopbackAdapter, Reply

_SERVER_INFO = b"# Server\r\nredis_version:7.2.0\r\nredis_mode:standalone\r\n"
_HEALTH = (b"status", b"ok", b"mode", b"read-only")
_ARITY = b"-ERR wrong number of arguments\r\n"
_WRONG_TYPE = b"-WRONGTYPE incompatible value type\r\n"
_DENIED = b"-NOPERM operation not permitted\r\n"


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
                value = session.public_portal
                session.observe_public(PublicFact.PORTAL, value)
                return Reply(bulk(value))
            return Reply(bulk(None))
        if key == b"public:portal":
            return Reply(_WRONG_TYPE)
        if key == b"public:health":
            session.observe_public(PublicFact.HEALTH, _HEALTH[1])
            return Reply(bulk_array(_HEALTH))
        return Reply(bulk_array(()))

    # No general-purpose datastore, authentication, command execution or fallback.
    operation = Operation.WRITE if command in (b"SET", b"DEL", b"HSET") else Operation.OTHER
    session.record(operation, ceiling_hit=True)
    return Reply(_DENIED)


class RedisAdapter(LoopbackAdapter):
    def __init__(self) -> None:
        super().__init__(read_command, handle_command, b"-ERR invalid protocol frame\r\n")
