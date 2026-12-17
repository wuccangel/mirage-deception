"""RESP2 fragmentation, size limits and response framing, without a listener."""

import asyncio

import pytest

from mirage.protocols.resp import (
    MAX_ARGUMENTS,
    MAX_BULK,
    MAX_LINE,
    FrameError,
    bulk,
    bulk_array,
    read_command,
)


def _stream(data):
    reader = asyncio.StreamReader(limit=MAX_LINE)
    reader.feed_data(data)
    reader.feed_eof()
    return reader


async def test_one_command_at_a_time_including_clean_eof():
    reader = _stream(b"PING\r\n*2\r\n$3\r\nGET\r\n$4\r\nname\r\nquit\n")
    assert await read_command(reader) == (b"PING",)
    assert await read_command(reader) == (b"GET", b"name")
    assert await read_command(reader) == (b"quit",)
    assert await read_command(reader) is None


async def test_fragmented_bulk_array_includes_binary_and_empty_arguments():
    reader = asyncio.StreamReader(limit=MAX_LINE)
    task = asyncio.create_task(read_command(reader))
    for part in (b"*3\r", b"\n$3\r\nGET\r\n$4\r\n\x00\r", b"\nX\r\n$0\r\n\r\n"):
        reader.feed_data(part)
        await asyncio.sleep(0)
    assert await asyncio.wait_for(task, 1) == (b"GET", b"\x00\r\nX", b"")


@pytest.mark.parametrize(
    "data",
    [
        b"\r\n",
        b"GET",
        b"*0\r\n",
        b"*-1\r\n",
        b"*1\n",
        b"*1\r\n*2\r\n",
        b"*1\r\n$-1\r\n",
        b"*1\r\n$4\r\nPIN",
        b"*1\r\n$4\r\nPINGxx",
        b"*1\r\n$%d\r\n" % (MAX_BULK + 1),
        b"*%d\r\n" % (MAX_ARGUMENTS + 1),
        b"PING " + b"x " * MAX_ARGUMENTS + b"\n",
        b"A" * (MAX_LINE + 1) + b"\n",
        b"*2\r\n" + bulk(b"x" * MAX_BULK) * 2,
    ],
)
async def test_rejects_malformed_truncated_and_oversized_frames(data):
    with pytest.raises(FrameError):
        await read_command(_stream(data))


async def test_rejects_excess_length_before_waiting_for_payload():
    reader = asyncio.StreamReader()
    reader.feed_data(b"*1\r\n$999999999999\r\n")
    with pytest.raises(FrameError):
        await asyncio.wait_for(read_command(reader), 1)


def test_binary_safe_reply_lengths_and_null():
    assert bulk(None) == b"$-1\r\n"
    assert bulk_array([]) == b"*0\r\n"
    assert bulk_array([b"", b"\r\n"]) == b"*2\r\n$0\r\n\r\n$2\r\n\r\n\r\n"
    assert bulk("中".encode()).startswith(b"$3\r\n")
