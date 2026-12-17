"""MQ HTTP framing limits and response encoding without any network I/O."""

import asyncio
import json
from http import HTTPStatus

import pytest

from mirage.protocols.mq_http import MAX_HEADERS, json_reply, read_request
from mirage.protocols.stream import MAX_LINE, FrameError


def _reader(data):
    reader = asyncio.StreamReader(limit=MAX_LINE)
    reader.feed_data(data)
    reader.feed_eof()
    return reader


async def test_fragmented_header_only_retains_method_and_path():
    reader = asyncio.StreamReader(limit=MAX_LINE)
    task = asyncio.create_task(read_request(reader))
    reader.feed_data(b"GET /api/overview?note=discard HTTP/1.1\r\nHo")
    await asyncio.sleep(0)
    assert not task.done()
    reader.feed_data(b"st: localhost\r\nX-Note: discard\r\n\r\n")
    assert await asyncio.wait_for(task, 1) == (b"GET", b"/api/overview")
    assert await read_request(_reader(b"")) is None


async def test_header_count_limit_inclusive():
    data = b"HEAD / HTTP/1.0\r\n" + b"X-Note: ok\r\n" * MAX_HEADERS + b"\r\n"
    assert await read_request(_reader(data)) == (b"HEAD", b"/")


@pytest.mark.parametrize(
    "data",
    [
        b"GET / HTTP/1.1\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: local\r\n",
        b"GET / HTTP/1.0\n\n",
        b"GET / HTTP/2.0\r\nHost: local\r\n\r\n",
        b"GET / HTTP/1.0\r\n folded\r\n\r\n",
        b"GET http://example.invalid/ HTTP/1.0\r\n\r\n",
        b"GET / HTTP/1.0\r\n" + b"X: 1\r\n" * (MAX_HEADERS + 1) + b"\r\n",
        b"GET / HTTP/1.0\r\n" + (b"X: " + b"z" * 1800 + b"\r\n") * 5 + b"\r\n",
        b"GET /" + b"z" * MAX_LINE + b" HTTP/1.0\r\n\r\n",
    ],
)
async def test_invalid_request_is_terminal(data):
    with pytest.raises(FrameError):
        await read_request(_reader(data))


@pytest.mark.parametrize(
    "header",
    [
        b"Content-Length: 100",
        b"Transfer-Encoding: chunked",
        b"Expect: 100-continue",
        b"Upgrade: other",
        b"Authorization: placeholder",
        b"Cookie: placeholder",
        b"Proxy-Authorization: placeholder",
    ],
)
async def test_unsupported_headers_rejected_without_waiting_for_a_body(header):
    reader = asyncio.StreamReader()
    reader.feed_data(b"GET / HTTP/1.1\r\nHost: local\r\n" + header + b"\r\n\r\n")
    with pytest.raises(FrameError):
        await asyncio.wait_for(read_request(reader), 1)


def test_head_and_get_have_identical_headers_and_utf8_byte_lengths():
    value = {"name": "示例门户"}
    response = json_reply(HTTPStatus.OK, value)
    header, body = response.data.split(b"\r\n\r\n")
    assert response.close and json.loads(body) == value
    assert b"Content-Length: %d\r\n" % len(body) in header
    assert json_reply(HTTPStatus.OK, value, head=True).data == header + b"\r\n\r\n"
    assert b"Connection: close" in header and b"Cache-Control: no-store" in header
