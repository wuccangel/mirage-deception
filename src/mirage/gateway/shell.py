"""Tier-1 business shell: login page, health, robots, OpenAPI, static assets, auth basics."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from urllib.parse import unquote

from mirage.core.types import CanaryKind, ResponseTier, Role
from mirage.gateway.context import RequestInfo, ShellResponse
from mirage.gateway.shaping import Shaper
from mirage.gateway.tripwires import TripwireMatcher
from mirage.world.iam import TokenError
from mirage.world.view import WorldView

TOKEN_TTL = 3600


@dataclass(slots=True)
class ShellContext:
    req: RequestInfo
    world: WorldView
    shaper: Shaper
    matcher: TripwireMatcher
    request_id: str
    now: float


Handler = Callable[[ShellContext], Awaitable[ShellResponse]]


def _json(status: int, obj: object, **kw: object) -> ShellResponse:
    return ShellResponse(status, json.dumps(obj, separators=(",", ":")).encode(),
                         "application/json", **kw)  # type: ignore[arg-type]


def _html(body: str, status: int = 200) -> ShellResponse:
    return ShellResponse(status, body.encode(), "text/html")


_CSS = (
    "body{font-family:Segoe UI,Arial,sans-serif;background:#f4f6f8;margin:0}"
    ".card{max-width:360px;margin:12vh auto;background:#fff;padding:32px;border-radius:8px;"
    "box-shadow:0 2px 8px rgba(0,0,0,.12)}"
    "h1{font-size:20px;margin:0 0 20px}input{width:100%;padding:8px;margin:6px 0 14px;"
    "box-sizing:border-box}button{padding:8px 16px}.err{color:#b00020;font-size:13px}"
)
_JS = (
    "document.addEventListener('DOMContentLoaded',function(){var f=document.getElementById('f');"
    "function loadReports(tok){return fetch('/api/v1/reports?sort=id&limit=10',"
    "{headers:tok?{'Authorization':'Bearer '+tok}:{}}).then(function(r){return r.json()})}"
    "window.__finopsLoadReports=loadReports;"
    "if(!f)return;f.addEventListener('submit',function(e){e.preventDefault();"
    "fetch('/api/v1/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},"
    "body:JSON.stringify({username:f.username.value,password:f.password.value})})"
    ".then(function(r){return r.json()}).then(function(d){var m=document.getElementById('m');"
    "if(d.access_token){m.textContent='Signed in';loadReports(d.access_token).catch(function(){})}"
    "else{m.textContent=(d.error&&d.error.message)||'Error'}})})});"
)


async def index(ctx: ShellContext) -> ShellResponse:
    hidden = ctx.matcher.hidden_paths()
    note = f"<!-- TODO(ops): retire legacy path {hidden[0]} before next release -->\n" if hidden else ""
    name = ctx.world.base.scenario.persona.name
    return _html(
        f"<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>{name}</title>"
        f"<link rel=\"stylesheet\" href=\"/static/app.css\"></head><body>\n{note}"
        f"<div class=\"card\"><h1>{name}</h1>"
        "<form id=\"f\" method=\"post\" action=\"/api/v1/auth/login\">"
        "<label>Username<input name=\"username\" autocomplete=\"username\"></label>"
        "<label>Password<input name=\"password\" type=\"password\" "
        "autocomplete=\"current-password\"></label>"
        "<button type=\"submit\">Sign in</button><div id=\"m\" class=\"err\"></div></form></div>"
        "<script src=\"/static/app.js\"></script></body></html>\n"
    )


async def healthz(ctx: ShellContext) -> ShellResponse:
    return _json(200, {"status": "ok"})


async def robots(ctx: ShellContext) -> ShellResponse:
    lines = ["User-agent: *", "Disallow: /api/v1/admin/"]
    lines += [f"Disallow: {p}/" for p in ctx.matcher.hidden_paths()]
    return ShellResponse(200, ("\n".join(lines) + "\n").encode(), "text/plain", cacheable=True)


async def static_css(ctx: ShellContext) -> ShellResponse:
    return ShellResponse(200, _CSS.encode(), "text/css", cacheable=True)


async def static_js(ctx: ShellContext) -> ShellResponse:
    return ShellResponse(200, _JS.encode(), "application/javascript", cacheable=True)


async def openapi(ctx: ShellContext) -> ShellResponse:
    doc = {
        "openapi": "3.0.3",
        "info": {"title": ctx.world.base.scenario.persona.name, "version": "2.7.3"},
        "paths": {
            "/healthz": {"get": {"summary": "Liveness probe"}},
            "/api/v1/auth/login": {"post": {"summary": "Obtain an access token"}},
            "/api/v1/me": {
                "get": {
                    "summary": "Current user profile",
                    "security": [{"bearerAuth": []}],
                }
            },
            "/api/v1/reports": {
                "get": {
                    "summary": "List financial reports",
                    "parameters": [
                        {"name": "sort", "in": "query", "schema": {"type": "string"}},
                        {"name": "filter", "in": "query", "schema": {"type": "string"}},
                        {"name": "limit", "in": "query", "schema": {"type": "integer"}},
                        {"name": "offset", "in": "query", "schema": {"type": "integer"}},
                    ],
                }
            },
            "/api/v1/reports/export": {
                "get": {
                    "summary": "Export financial reports with optional template callback",
                    "parameters": [
                        {"name": "sort", "in": "query", "schema": {"type": "string"}},
                        {"name": "filter", "in": "query", "schema": {"type": "string"}},
                        {"name": "template_url", "in": "query", "schema": {"type": "string"}},
                    ],
                }
            },
            "/api/v1/reports/{id}/preview": {
                "get": {
                    "summary": "Preview exported report artifact",
                    "parameters": [
                        {
                            "name": "id",
                            "in": "path",
                            "required": True,
                            "schema": {"type": "integer"},
                        },
                        {"name": "file", "in": "query", "schema": {"type": "string"}},
                    ],
                }
            },
            "/api/v1/download": {
                "get": {
                    "summary": "Download archived export file",
                    "parameters": [
                        {"name": "path", "in": "query", "schema": {"type": "string"}},
                    ],
                }
            },
            "/api/v1/tickets": {
                "get": {
                    "summary": "List operational tickets",
                    "security": [{"bearerAuth": []}],
                    "parameters": [
                        {"name": "limit", "in": "query", "schema": {"type": "integer"}},
                        {"name": "offset", "in": "query", "schema": {"type": "integer"}},
                    ],
                }
            },
            "/api/v1/tickets/{id}": {
                "get": {
                    "summary": "Retrieve operational ticket details",
                    "security": [{"bearerAuth": []}],
                    "parameters": [
                        {
                            "name": "id",
                            "in": "path",
                            "required": True,
                            "schema": {"type": "integer"},
                        },
                    ],
                }
            },
            "/api/v1/integrations/webhooks/test": {
                "post": {
                    "summary": "Send a test webhook callback",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {"url": {"type": "string"}},
                                    "required": ["url"],
                                }
                            }
                        },
                    },
                }
            },
        },
        "components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}},
    }
    return _json(200, doc)


async def login(ctx: ShellContext) -> ShellResponse:
    try:
        data = json.loads(ctx.req.body or b"{}")
        username, password = str(data["username"]), str(data["password"])
    except (ValueError, KeyError, TypeError):
        return ctx.shaper.error(400, ctx.req.path, ctx.request_id)
    world = ctx.world
    account = world.schema.select("accounts", where={"username": username}, limit=1)
    if account.rows:
        stored = account.rows[0]["pwd_hash"]
        digest = "sha256$" + hashlib.sha256(password.encode()).hexdigest()
        if stored == digest:
            user = world.base.user_by_name(username)
            assert user is not None
            token = world.iam.issue_token(user.username, user.id, Role(user.role),
                                          TOKEN_TTL, now=ctx.now)
            await world.register_canary_token(token, CanaryKind.JWT.value, "auth.login")
            return _json(200, {"access_token": token, "token_type": "bearer",
                               "expires_in": TOKEN_TTL,
                               "user": {"id": user.id, "username": user.username,
                                        "role": user.role}})
    return _json(401, {"error": {"code": "invalid_credentials",
                                 "message": "Invalid username or password",
                                 "request_id": ctx.request_id}})


async def me(ctx: ShellContext) -> ShellResponse:
    auth = ctx.req.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        return _unauthorized(ctx)
    try:
        claims = ctx.world.iam.verify_token(auth[7:].strip(), now=ctx.now)
    except TokenError:
        return _unauthorized(ctx)
    row = ctx.world.schema.get_row("accounts", claims.uid)
    if row is None:
        return _unauthorized(ctx)
    return _json(200, {"id": row["id"], "username": row["username"], "email": row["email"],
                       "role": row["role"], "created_at": row["created_at"]})


def _unauthorized(ctx: ShellContext) -> ShellResponse:
    resp = ctx.shaper.error(401, ctx.req.path, ctx.request_id)
    resp.headers["WWW-Authenticate"] = "Bearer"
    return resp


async def hidden_forbidden(ctx: ShellContext) -> ShellResponse:
    resp = ctx.shaper.error(403, ctx.req.path, ctx.request_id)
    resp.tier = ResponseTier.TIER1_TEMPLATE
    return resp


ROUTES: dict[str, dict[str, Handler]] = {
    "/": {"GET": index},
    "/login": {"GET": index},
    "/healthz": {"GET": healthz},
    "/api/v1/health": {"GET": healthz},
    "/robots.txt": {"GET": robots},
    "/static/app.css": {"GET": static_css},
    "/static/app.js": {"GET": static_js},
    "/api/v1/openapi.json": {"GET": openapi},
    "/api/v1/auth/login": {"POST": login},
    "/api/v1/me": {"GET": me},
}


async def dispatch(ctx: ShellContext) -> ShellResponse:
    """Route to a shell handler, or produce the uniform 404/405/403 response."""
    req = ctx.req
    path = unquote(req.path.split("?", 1)[0])
    key = path if path == "/" else path.rstrip("/")
    methods = ROUTES.get(key)
    if methods is None:
        for hidden in ctx.matcher.hidden_paths():
            if key.lower().startswith(hidden.lower().rstrip("/")):
                return await hidden_forbidden(ctx)
        return ctx.shaper.error(404, req.path, ctx.request_id)
    method = "GET" if req.method == "HEAD" else req.method
    if req.method == "OPTIONS":
        allow = ", ".join(sorted({*methods, "HEAD", "OPTIONS"} if "GET" in methods
                                 else {*methods, "OPTIONS"}))
        return ShellResponse(204, b"", "text/plain", {"Allow": allow})
    handler = methods.get(method)
    if handler is None:
        allow = ", ".join(sorted({*methods, "OPTIONS"}))
        return ctx.shaper.error(405, req.path, ctx.request_id, allow=allow)
    return await handler(ctx)
