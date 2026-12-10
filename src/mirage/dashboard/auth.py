"""Constant-time Bearer authentication helpers for the blue-team admin console (P3-C1)."""

from __future__ import annotations

import hmac
from collections.abc import Awaitable, Callable

from fastapi import Depends, HTTPException, WebSocket
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

_bearer = HTTPBearer(auto_error=False)


def verify_token(supplied: str | None, expected: str) -> bool:
    """Compare a supplied token against the configured admin token in constant time."""
    if not supplied or not expected:
        return False
    return hmac.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8"))


def make_auth_dependency(expected_token: str) -> Callable[..., Awaitable[None]]:
    """Build a FastAPI dependency enforcing ``Authorization: Bearer <token>``."""

    async def require_auth(
        creds: HTTPAuthorizationCredentials | None = Depends(_bearer),  # noqa: B008
    ) -> None:
        supplied = creds.credentials if creds else None
        if not verify_token(supplied, expected_token):
            raise HTTPException(
                status_code=401,
                detail="unauthorized",
                headers={"WWW-Authenticate": "Bearer"},
            )

    return require_auth


def extract_ws_token(websocket: WebSocket) -> str | None:
    """Extract a Bearer token from WebSocket query string or ``Authorization`` header."""
    query_tok = websocket.query_params.get("token")
    if query_tok:
        return query_tok
    auth_hdr = websocket.headers.get("authorization", "")
    if auth_hdr.lower().startswith("bearer "):
        tok = auth_hdr[7:].strip()
        if tok:
            return tok
    return None
