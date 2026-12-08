"""Blue-team admin surface (127.0.0.1:9090). Phase 1: authenticated read-only inspection API."""

from __future__ import annotations

import hmac
from typing import TYPE_CHECKING, Any

from fastapi import Depends, FastAPI, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

if TYPE_CHECKING:
    from mirage.runtime import Runtime

_bearer = HTTPBearer(auto_error=False)


def create_admin_app(rt: Runtime) -> FastAPI:
    app = FastAPI(title="Mirage Admin", docs_url=None, redoc_url=None, openapi_url=None)
    token = rt.settings.admin_token.encode()

    async def require_auth(
        creds: HTTPAuthorizationCredentials | None = Depends(_bearer),  # noqa: B008
    ) -> None:
        supplied = creds.credentials.encode() if creds else b""
        if not hmac.compare_digest(supplied, token):
            raise HTTPException(status_code=401, detail="unauthorized",
                                headers={"WWW-Authenticate": "Bearer"})

    auth = [Depends(require_auth)]

    @app.get("/healthz", dependencies=auth)
    async def healthz() -> dict[str, Any]:
        return {"status": "ok", "event_drops": rt.bus.dropped_count}

    @app.get("/api/sessions", dependencies=auth)
    async def sessions(limit: int = 100) -> list[dict[str, Any]]:
        recs = await rt.sessions.list_recent(min(max(limit, 1), 500))
        return [_rec(r) for r in recs]

    @app.get("/api/sessions/{session_id}", dependencies=auth)
    async def session_detail(session_id: str) -> dict[str, Any]:
        rec = await rt.sessions.get(session_id)
        if rec is None:
            raise HTTPException(status_code=404, detail="session not found")
        return {**_rec(rec), "canaries": await rt.canaries.list_for_session(session_id)}

    @app.get("/api/sessions/{session_id}/timeline", dependencies=auth)
    async def timeline(session_id: str) -> dict[str, Any]:
        if await rt.sessions.get(session_id) is None:
            raise HTTPException(status_code=404, detail="session not found")
        await rt.sink.flush()
        return {
            "requests": await rt.requests.list_for_session(session_id),
            "events": await rt.events.list_for_session(session_id),
        }

    @app.get("/api/sessions/{session_id}/world", dependencies=auth)
    async def world(session_id: str) -> dict[str, Any]:
        rec = await rt.sessions.get(session_id)
        if rec is None:
            raise HTTPException(status_code=404, detail="session not found")
        return (await rt.worlds.view_for(rec)).describe()

    return app


def _rec(r: Any) -> dict[str, Any]:
    return {s: getattr(r, s) for s in r.__slots__}
