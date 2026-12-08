"""Response shaping: one consistent nginx+ASGI fingerprint for EVERY response."""

from __future__ import annotations

import hashlib
import json
from email.utils import formatdate

from starlette.responses import Response

from mirage.core.clock import Clock
from mirage.core.http import ShellResponse

_REASONS = {
    200: "OK", 201: "Created", 204: "No Content", 301: "Moved Permanently", 302: "Found",
    400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found",
    405: "Method Not Allowed", 413: "Request Entity Too Large", 414: "Request-URI Too Large",
    429: "Too Many Requests", 500: "Internal Server Error",
}
_ERROR_CODES = {
    400: "bad_request", 401: "unauthorized", 403: "forbidden", 404: "not_found",
    405: "method_not_allowed", 413: "payload_too_large", 414: "uri_too_long",
    429: "rate_limited", 500: "internal_error",
}
_ERROR_MESSAGES = {
    400: "The request could not be understood", 401: "Authentication required",
    403: "Access denied", 404: "Resource not found", 405: "Method not allowed",
    413: "Request body too large", 414: "Request URI too long",
    429: "Too many requests", 500: "Internal server error",
}


class Shaper:
    def __init__(self, server_header: str, clock: Clock) -> None:
        self._server = server_header
        self._clock = clock

    def error(
        self, status: int, path: str, request_id: str, allow: str | None = None
    ) -> ShellResponse:
        """Uniform error: JSON under /api/, nginx-style HTML elsewhere."""
        headers = {"Allow": allow} if allow else {}
        if path.startswith("/api/"):
            body = json.dumps(
                {"error": {"code": _ERROR_CODES.get(status, "error"),
                           "message": _ERROR_MESSAGES.get(status, "Error"),
                           "request_id": request_id}},
                separators=(",", ":"),
            ).encode()
            return ShellResponse(status, body, "application/json", headers)
        reason = _REASONS.get(status, "Error")
        html = (
            f"<html>\r\n<head><title>{status} {reason}</title></head>\r\n<body>\r\n"
            f"<center><h1>{status} {reason}</h1></center>\r\n"
            f"<hr><center>{self._server}</center>\r\n</body>\r\n</html>\r\n"
        ).encode()
        return ShellResponse(status, html, "text/html", headers)

    def finalize(self, resp: ShellResponse, request_id: str, method: str = "GET") -> Response:
        body = resp.body
        ctype = resp.content_type
        if ctype.startswith(("text/", "application/json", "application/javascript")):
            ctype += "; charset=utf-8" if "charset" not in ctype else ""
        headers: dict[str, str] = {
            "Server": self._server,
            "Date": formatdate(self._clock.timestamp(), usegmt=True),
            "Content-Type": ctype,
            "Content-Length": str(len(body)),
            "Connection": "keep-alive",
        }
        if resp.status == 200 and method in {"GET", "HEAD"} and resp.cacheable and body:
            headers["ETag"] = f'"{hashlib.sha1(body).hexdigest()[:16]}"'
            headers["Cache-Control"] = "public, max-age=3600"
        headers["X-Request-ID"] = request_id
        headers["X-Content-Type-Options"] = "nosniff"
        headers.update(resp.headers)
        if method == "HEAD":
            body = b""  # headers (incl. Content-Length) describe the GET body
        return Response(content=body, status_code=resp.status, headers=headers)
