"""One bounded HTTP request per connection for the local MQ status simulation."""

from __future__ import annotations

import asyncio
import json
from http import HTTPStatus

import h11

from mirage.protocols.stream import Command, FrameError, Reply, read_line

MAX_HEADER_BYTES = 8192
MAX_HEADERS = 32


async def read_request(reader: asyncio.StreamReader) -> Command | None:
    """Keep only method and path. Never forward headers, queries or bodies to the adapter."""
    head = bytearray()
    try:
        for _ in range(MAX_HEADERS + 2):  # request line, fields, empty terminator
            line = await read_line(reader)
            if not line.endswith(b"\r\n") or line.startswith((b" ", b"\t")):
                raise FrameError("invalid HTTP line")
            if len(head) + len(line) > MAX_HEADER_BYTES:
                raise FrameError("HTTP headers too large")
            head.extend(line)
            if line == b"\r\n":
                break
        else:
            raise FrameError("too many HTTP headers")
    except asyncio.IncompleteReadError as exc:
        if not head and not exc.partial:
            return None
        raise FrameError("incomplete HTTP request") from None

    parser = h11.Connection(h11.SERVER, max_incomplete_event_size=MAX_HEADER_BYTES)
    try:
        parser.receive_data(bytes(head))
        request = parser.next_event()
    except h11.RemoteProtocolError:
        raise FrameError("invalid HTTP request") from None
    if not isinstance(request, h11.Request) or request.http_version not in (b"1.0", b"1.1"):
        raise FrameError("unsupported HTTP request")
    if not request.target.startswith(b"/") or request.target.startswith(b"//"):
        raise FrameError("expected origin-form target")
    for name, value in request.headers:
        if name in (b"authorization", b"proxy-authorization", b"cookie"):
            raise FrameError("credentials not accepted")
        if name in (b"transfer-encoding", b"upgrade", b"expect"):
            raise FrameError("unsupported HTTP framing")
        if name == b"content-length" and value != b"0":
            raise FrameError("request bodies not accepted")
    return request.method, request.target.partition(b"?")[0]


def json_reply(status: HTTPStatus, data: object, *, head: bool = False) -> Reply:
    body = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    headers = (
        f"HTTP/1.1 {status.value} {status.phrase}\r\n"
        "Content-Type: application/json; charset=utf-8\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Cache-Control: no-store\r\n"
        "X-Content-Type-Options: nosniff\r\n"
        "Connection: close\r\n"
    )
    if status == HTTPStatus.METHOD_NOT_ALLOWED:
        headers += "Allow: GET, HEAD\r\n"
    return Reply((headers + "\r\n").encode("ascii") + (b"" if head else body), close=True)
