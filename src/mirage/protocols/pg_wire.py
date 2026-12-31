"""Pure-Python PostgreSQL v3.0 wire protocol codec (Phase 11-B)."""

from __future__ import annotations

import asyncio
import struct

from mirage.protocols.stream import FrameError

SSL_REQUEST_CODE = 80877103
PROTOCOL_V3 = 196608
MAX_PG_PACKET = 8192


def _msg(tag: bytes, payload: bytes) -> bytes:
    return tag + struct.pack("!I", len(payload) + 4) + payload


def auth_cleartext_password() -> bytes:
    return _msg(b"R", struct.pack("!I", 3))


def auth_ok() -> bytes:
    return _msg(b"R", struct.pack("!I", 0))


def parameter_status(name: str, value: str) -> bytes:
    return _msg(b"S", name.encode("utf-8") + b"\x00" + value.encode("utf-8") + b"\x00")


def ready_for_query(status: bytes = b"I") -> bytes:
    return _msg(b"Z", status[:1])


def error_response(sqlstate: str, message: str, severity: str = "ERROR") -> bytes:
    payload = (
        b"S" + severity.encode("ascii") + b"\x00"
        + b"C" + sqlstate.encode("ascii") + b"\x00"
        + b"M" + message.encode("utf-8") + b"\x00"
        + b"\x00"
    )
    return _msg(b"E", payload)


def row_description(columns: tuple[str, ...]) -> bytes:
    parts = [struct.pack("!H", len(columns))]
    for col in columns:
        # name\0, table_oid=0, attr_num=0, type_oid=25(text), type_size=-1, type_mod=-1, fmt=0(text)
        parts.append(col.encode("utf-8") + b"\x00" + struct.pack("!IhIhih", 0, 0, 25, -1, -1, 0))
    return _msg(b"T", b"".join(parts))


def data_row(values: tuple[str | None, ...]) -> bytes:
    parts = [struct.pack("!H", len(values))]
    for val in values:
        if val is None:
            parts.append(struct.pack("!i", -1))
        else:
            raw = val.encode("utf-8")
            parts.append(struct.pack("!i", len(raw)) + raw)
    return _msg(b"D", b"".join(parts))


def command_complete(tag: str) -> bytes:
    return _msg(b"C", tag.encode("ascii") + b"\x00")


async def read_startup(reader: asyncio.StreamReader) -> tuple[int, dict[str, str]]:
    """Read initial StartupMessage or SSLRequest."""
    hdr = await reader.readexactly(8)
    length, code = struct.unpack("!II", hdr)
    if length < 8 or length > MAX_PG_PACKET:
        raise FrameError("invalid PostgreSQL startup length")
    if code == SSL_REQUEST_CODE:
        return code, {}
    if code != PROTOCOL_V3:
        raise FrameError("unsupported PostgreSQL protocol version")
    body = await reader.readexactly(length - 8)
    tokens = body.split(b"\x00")
    params: dict[str, str] = {}
    idx = 0
    while idx + 1 < len(tokens) and tokens[idx]:
        params[tokens[idx].decode("utf-8", errors="replace")] = tokens[idx + 1].decode(
            "utf-8", errors="replace"
        )
        idx += 2
    return code, params


async def read_frontend_message(reader: asyncio.StreamReader) -> tuple[bytes, bytes] | None:
    """Read one typed frontend message (e.g. 'p' password, 'Q' query, 'X' terminate)."""
    try:
        hdr = await reader.readexactly(5)
    except asyncio.IncompleteReadError as exc:
        if not exc.partial:
            return None
        raise FrameError("incomplete PostgreSQL message") from None
    mtype = hdr[:1]
    length = struct.unpack("!I", hdr[1:])[0]
    if length < 4 or length > MAX_PG_PACKET:
        raise FrameError("invalid PostgreSQL message length")
    payload = await reader.readexactly(length - 4) if length > 4 else b""
    return mtype, payload
