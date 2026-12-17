"""Bounded RESP2 command reader and binary-safe reply encoding."""

from __future__ import annotations

import asyncio
from collections.abc import Sequence

MAX_LINE = 2048
MAX_ARGUMENTS = 32
MAX_BULK = 8192
MAX_FRAME = 16384


class FrameError(ValueError):
    """Invalid or oversized input. The stream must not be reused after this error."""


async def _line(reader: asyncio.StreamReader) -> bytes:
    try:
        line = await reader.readuntil(b"\n")
    except asyncio.LimitOverrunError:
        raise FrameError("line too long") from None
    if len(line) > MAX_LINE:
        raise FrameError("line too long")
    return line


def _length(header: bytes, prefix: bytes, maximum: int) -> int:
    digits = header[1:-2]
    if not (
        header.startswith(prefix)
        and header.endswith(b"\r\n")
        and len(digits) <= 5
        and digits.isdigit()
    ):
        raise FrameError("invalid length")
    length = int(digits)
    if length > maximum:
        raise FrameError("length exceeds limit")
    return length


async def read_command(reader: asyncio.StreamReader) -> tuple[bytes, ...] | None:
    """Consume exactly one flat bulk array or simple whitespace-delimited inline command."""
    try:
        first = await _line(reader)
    except asyncio.IncompleteReadError as exc:
        if not exc.partial:
            return None
        raise FrameError("incomplete line") from None
    if first.startswith(b"*"):
        count = _length(first, b"*", MAX_ARGUMENTS)
        size = len(first)
        args = []
        try:
            for _ in range(count):
                header = await _line(reader)
                length = _length(header, b"$", MAX_BULK)
                size += len(header) + length + 2
                if size > MAX_FRAME:
                    raise FrameError("frame too large")
                chunk = await reader.readexactly(length + 2)
                if not chunk.endswith(b"\r\n"):
                    raise FrameError("invalid terminator")
                args.append(chunk[:-2])
        except asyncio.IncompleteReadError:
            raise FrameError("incomplete array") from None
    else:
        args = first.split(maxsplit=MAX_ARGUMENTS)
    if not args or len(args) > MAX_ARGUMENTS or not args[0].isalpha():
        raise FrameError("invalid command")
    return tuple(args)


def bulk(value: bytes | None) -> bytes:
    if value is None:
        return b"$-1\r\n"
    return b"$%d\r\n" % len(value) + value + b"\r\n"


def bulk_array(values: Sequence[bytes]) -> bytes:
    return b"*%d\r\n" % len(values) + b"".join(bulk(value) for value in values)
