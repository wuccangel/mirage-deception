"""Target surface (:8080): a single catch-all ASGI app. No default FastAPI artifacts."""

from __future__ import annotations

import uuid
from typing import TYPE_CHECKING

from fastapi import FastAPI, Request
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.responses import Response

if TYPE_CHECKING:
    from mirage.runtime import Runtime

_METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]


def create_target_app(rt: Runtime) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    shaper = rt.gateway.shaper

    @app.exception_handler(StarletteHTTPException)
    async def _http_exc(request: Request, exc: StarletteHTTPException) -> Response:
        status = exc.status_code if exc.status_code in (400, 404, 405) else 500
        return shaper.finalize(
            shaper.error(status, request.url.path, uuid.uuid4().hex[:16]),
            uuid.uuid4().hex[:16], request.method,
        )

    @app.exception_handler(Exception)
    async def _any_exc(request: Request, exc: Exception) -> Response:
        return shaper.finalize(
            shaper.error(500, request.url.path, uuid.uuid4().hex[:16]),
            uuid.uuid4().hex[:16], request.method,
        )

    @app.api_route("/{full_path:path}", methods=_METHODS, include_in_schema=False)
    async def catch_all(request: Request) -> Response:
        return await rt.gateway.handle(request)

    return app
