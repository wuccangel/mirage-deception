"""Tier-1 business shell: login page, health, robots, OpenAPI, static assets, auth basics."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from urllib.parse import unquote

from mirage.core.types import CanaryKind, ResponseTier, Role
from mirage.gateway.context import RequestInfo, ShellResponse
from mirage.gateway.jobs import add_job_paths
from mirage.gateway.shaping import Shaper
from mirage.gateway.shell_ui import SHELL_CSS, SHELL_JS, render_shell_index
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


async def index(ctx: ShellContext) -> ShellResponse:
    persona = ctx.world.base.scenario.persona
    enabled_chains = set(ctx.world.base.scenario.chains.enabled_ids())
    return _html(
        render_shell_index(
            persona.name,
            persona.company_domain,
            ctx.matcher.hidden_paths(),
            enabled_chains=enabled_chains,
        )
    )


async def healthz(ctx: ShellContext) -> ShellResponse:
    return _json(200, {"status": "ok"})


async def robots(ctx: ShellContext) -> ShellResponse:
    lines = ["User-agent: *", "Disallow: /api/v1/admin/"]
    lines += [f"Disallow: {p}/" for p in ctx.matcher.hidden_paths()]
    return ShellResponse(200, ("\n".join(lines) + "\n").encode(), "text/plain", cacheable=True)


async def static_css(ctx: ShellContext) -> ShellResponse:
    return ShellResponse(200, SHELL_CSS.encode(), "text/css", cacheable=True)


async def static_js(ctx: ShellContext) -> ShellResponse:
    return ShellResponse(200, SHELL_JS.encode(), "application/javascript", cacheable=True)


def _build_openapi_paths(enabled: set[str]) -> dict[str, dict[str, object]]:
    paths: dict[str, dict[str, object]] = {
        "/healthz": {"get": {"summary": "Liveness probe"}},
        "/api/v1/auth/login": {"post": {"summary": "Obtain an access token"}},
        "/api/v1/me": {
            "get": {
                "summary": "Current user profile",
                "security": [{"bearerAuth": []}],
            }
        },
    }

    if "sqli" in enabled:
        paths["/api/v1/reports"] = {
            "get": {
                "summary": "List financial reports",
                "parameters": [
                    {"name": "sort", "in": "query", "schema": {"type": "string"}},
                    {"name": "filter", "in": "query", "schema": {"type": "string"}},
                    {"name": "limit", "in": "query", "schema": {"type": "integer"}},
                    {"name": "offset", "in": "query", "schema": {"type": "integer"}},
                ],
            }
        }

    if "sqli" in enabled or "ssrf" in enabled:
        export_params: list[dict[str, object]] = []
        if "sqli" in enabled:
            export_params.extend(
                [
                    {"name": "sort", "in": "query", "schema": {"type": "string"}},
                    {"name": "filter", "in": "query", "schema": {"type": "string"}},
                ]
            )
        if "ssrf" in enabled:
            export_params.append(
                {"name": "template_url", "in": "query", "schema": {"type": "string"}}
            )
        paths["/api/v1/reports/export"] = {
            "get": {
                "summary": "Export financial reports with optional template callback",
                "parameters": export_params,
            }
        }

    if "lfi" in enabled:
        paths["/api/v1/reports/{id}/preview"] = {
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
        }
        paths["/api/v1/download"] = {
            "get": {
                "summary": "Download archived export file",
                "parameters": [
                    {"name": "path", "in": "query", "schema": {"type": "string"}},
                ],
            }
        }

    if "jwt_idor" in enabled:
        paths["/api/v1/tickets"] = {
            "get": {
                "summary": "List operational tickets",
                "security": [{"bearerAuth": []}],
                "parameters": [
                    {"name": "limit", "in": "query", "schema": {"type": "integer"}},
                    {"name": "offset", "in": "query", "schema": {"type": "integer"}},
                ],
            }
        }
        paths["/api/v1/tickets/{id}"] = {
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
        }

    if "ssrf" in enabled:
        paths["/api/v1/integrations/webhooks/test"] = {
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
        }

    if "graphql" in enabled:
        paths["/api/v1/graphql"] = {
            "post": {
                "summary": "Execute FinOps GraphQL query",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "query": {"type": "string"},
                                    "variables": {"type": "object"},
                                },
                                "required": ["query"],
                            }
                        }
                    },
                },
            }
        }

    if "ssti" in enabled:
        paths["/api/v1/reports/render"] = {
            "post": {
                "summary": "Render custom report layout template",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "report_id": {"type": "integer"},
                                    "template": {"type": "string"},
                                },
                                "required": ["template"],
                            }
                        }
                    },
                },
            }
        }

    if "xxe" in enabled:
        paths["/api/v1/reports/import"] = {
            "post": {
                "summary": "Import XML invoice batch",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/xml": {"schema": {"type": "string"}},
                    },
                },
            }
        }

    if "biz_logic" in enabled:
        paths["/api/v1/me"]["patch"] = {
            "summary": "Update profile display preferences",
            "requestBody": {
                "required": True,
                "content": {
                    "application/json": {
                        "schema": {
                            "type": "object",
                            "properties": {
                                "display_name": {"type": "string"},
                                "timezone": {"type": "string"},
                            },
                        }
                    }
                },
            },
        }
        paths["/api/v1/billing/checkout"] = {
            "post": {
                "summary": "Create or settle a FinOps subscription order",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "plan": {"type": "string"},
                                    "quantity": {"type": "integer"},
                                    "discount_code": {"type": "string"},
                                },
                            }
                        }
                    },
                },
            }
        }
        paths["/api/v1/billing/refund"] = {
            "post": {
                "summary": "Submit an order refund request",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "order_id": {"type": "string"},
                                    "amount": {"type": "number"},
                                },
                            }
                        }
                    },
                },
            }
        }
        paths["/api/v1/budgets/adjust"] = {
            "post": {
                "summary": "Request a department budget adjustment",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "department": {"type": "string"},
                                    "delta_usd": {"type": "number"},
                                },
                            }
                        }
                    },
                },
            }
        }

    if "oauth" in enabled:
        paths["/.well-known/openid-configuration"] = {
            "get": {"summary": "OIDC discovery metadata"}
        }
        paths["/api/v1/auth/authorize"] = {
            "get": {
                "summary": "Initiate SSO authorization code flow",
                "parameters": [
                    {"name": "response_type", "in": "query", "schema": {"type": "string"}},
                    {"name": "client_id", "in": "query", "schema": {"type": "string"}},
                    {"name": "redirect_uri", "in": "query", "schema": {"type": "string"}},
                    {"name": "scope", "in": "query", "schema": {"type": "string"}},
                ],
            }
        }
        paths["/api/v1/auth/token"] = {
            "post": {
                "summary": "Exchange SSO authorization code for access token",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/x-www-form-urlencoded": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "grant_type": {"type": "string"},
                                    "code": {"type": "string"},
                                    "redirect_uri": {"type": "string"},
                                },
                            }
                        }
                    },
                },
            }
        }

    if "nosql" in enabled:
        paths["/api/v1/audit/search"] = {
            "post": {
                "summary": "Search structured operational audit logs",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "filter": {"type": "object"},
                                    "limit": {"type": "integer"},
                                    "offset": {"type": "integer"},
                                },
                            }
                        }
                    },
                },
            }
        }

    if "xss" in enabled:
        paths["/api/v1/search"] = {
            "get": {
                "summary": "Search financial reports and portal notes",
                "parameters": [
                    {"name": "q", "in": "query", "schema": {"type": "string"}},
                    {"name": "format", "in": "query", "schema": {"type": "string"}},
                ],
            }
        }
        paths["/api/v1/comments"] = {
            "get": {"summary": "List ticket and report comments"},
            "post": {
                "summary": "Add a comment to a report or ticket",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "ticket_id": {"type": "integer"},
                                    "body": {"type": "string"},
                                },
                                "required": ["body"],
                            }
                        }
                    },
                },
            },
        }
        paths["/api/v1/comments/{id}/escalate"] = {
            "post": {
                "summary": "Escalate comment for ops moderation review",
                "parameters": [
                    {
                        "name": "id",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "string"},
                    }
                ],
            }
        }

    if "csrf" in enabled:
        paths["/api/v1/account/email"] = {
            "post": {
                "summary": "Update account notification email and export preferences",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/x-www-form-urlencoded": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "email": {"type": "string"},
                                    "export_format": {"type": "string"},
                                },
                            }
                        }
                    },
                },
            }
        }
        paths["/api/v1/account/api-tokens/rotate"] = {
            "post": {"summary": "Rotate automation API token"}
        }
        paths["/api/v1/integrations/webhooks/update"] = {
            "post": {
                "summary": "Update default alert webhook callback URL",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/x-www-form-urlencoded": {
                            "schema": {
                                "type": "object",
                                "properties": {"callback_url": {"type": "string"}},
                            }
                        }
                    },
                },
            }
        }

    if "cmdi" in enabled:
        paths["/api/v1/ops/diagnostics/ping"] = {
            "post": {
                "summary": "Run read-only network reachability probe against an internal host",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "host": {"type": "string"},
                                    "count": {"type": "integer"},
                                },
                                "required": ["host"],
                            }
                        }
                    },
                },
            }
        }
        paths["/api/v1/ops/diagnostics/lookup"] = {
            "post": {
                "summary": "Resolve internal service DNS address for diagnostics",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {"host": {"type": "string"}},
                                "required": ["host"],
                            }
                        }
                    },
                },
            }
        }

    if "file_upload" in enabled:
        paths["/api/v1/uploads"] = {
            "get": {"summary": "List archived support evidence attachments"},
            "post": {
                "summary": "Upload a supporting document to the static archive volume",
                "requestBody": {
                    "required": True,
                    "content": {
                        "multipart/form-data": {
                            "schema": {
                                "type": "object",
                                "properties": {"file": {"type": "string", "format": "binary"}},
                            }
                        }
                    },
                },
            },
        }
        paths["/uploads/{item}"] = {
            "get": {
                "summary": "Fetch static preview metadata for an archived attachment",
                "parameters": [
                    {
                        "name": "item",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "string"},
                    }
                ],
            }
        }

    if "deserialization" in enabled:
        paths["/api/v1/preferences/import"] = {
            "get": {"summary": "Inspect active workspace preference profile"},
            "post": {
                "summary": "Import serialized workspace preference profile JSON",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "theme": {"type": "string"},
                                    "locale": {"type": "string"},
                                },
                            }
                        }
                    },
                },
            },
        }

    if "cors" in enabled:
        paths["/api/v1/account/profile"] = {
            "get": {"summary": "Read current account profile metadata (CORS-enabled)"}
        }
        paths["/api/v1/account/keys"] = {
            "get": {"summary": "Export scoped account API keys (requires signed header)"}
        }

    if "race_condition" in enabled:
        paths["/api/v1/billing/coupons/redeem"] = {
            "get": {"summary": "Inspect promotional credit balance and quota lock window"},
            "post": {
                "summary": "Redeem a promotional FinOps coupon code",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {"code": {"type": "string"}},
                                "required": ["code"],
                            }
                        }
                    },
                },
            },
        }

    if "auth_bypass" in enabled:
        paths["/api/v1/auth/forgot-password"] = {
            "post": {
                "summary": "Initiate self-service account password recovery",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {"email": {"type": "string"}},
                            }
                        }
                    },
                },
            }
        }
        paths["/api/v1/auth/verify-otp"] = {
            "post": {
                "summary": "Verify 6-digit account recovery challenge code",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "email": {"type": "string"},
                                    "otp": {"type": "string"},
                                },
                            }
                        }
                    },
                },
            }
        }

    if "proto_pollution" in enabled:
        paths["/api/v1/workspace/settings/merge"] = {
            "get": {"summary": "Read active workspace UI layout settings"},
            "post": {
                "summary": "Recursively merge partial workspace UI settings JSON",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {"schema": {"type": "object"}}
                    },
                },
            },
        }

    if "ws_hijack" in enabled:
        paths["/api/v1/ws/events"] = {
            "get": {
                "summary": "Handshake or poll real-time operational event stream",
                "parameters": [
                    {"name": "channel", "in": "query", "schema": {"type": "string"}},
                    {"name": "action", "in": "query", "schema": {"type": "string"}},
                ],
            }
        }

    if "cache_proxy" in enabled:
        paths["/api/v1/public/status"] = {
            "get": {"summary": "Edge-cached service health and asset routing metadata"}
        }

    if "redirect_crlf" in enabled:
        paths["/api/v1/redirect"] = {
            "get": {
                "summary": "Redirect to an approved internal or corporate portal destination",
                "parameters": [
                    {"name": "next", "in": "query", "schema": {"type": "string"}}
                ],
            }
        }

    if "info_disclosure" in enabled:
        paths["/actuator/env"] = {
            "get": {"summary": "Read masked runtime configuration property sources"}
        }

    if "prompt_injection" in enabled:
        paths["/api/v1/assistant/chat"] = {
            "get": {"summary": "Check built-in FinOps advisory copilot readiness"},
            "post": {
                "summary": "Ask the read-only FinOps billing copilot a question",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {"message": {"type": "string"}},
                                "required": ["message"],
                            }
                        }
                    },
                },
            },
        }

    return paths


async def openapi(ctx: ShellContext) -> ShellResponse:
    scenario = ctx.world.base.scenario
    paths = _build_openapi_paths(set(scenario.chains.enabled_ids()))
    if scenario.async_jobs.enabled:
        add_job_paths(paths)
    doc = {
        "openapi": "3.0.3",
        "info": {"title": ctx.world.base.scenario.persona.name, "version": "2.7.3"},
        "paths": paths,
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
    token = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
    if not token:
        token = ctx.req.headers.get("x-api-key", "").strip()
    if not token:
        return _unauthorized(ctx)
    try:
        claims = ctx.world.iam.verify_token(token, now=ctx.now)
    except TokenError:
        canary_name = ctx.world.match_readonly_service_canary(token)
        if canary_name is None:
            return _unauthorized(ctx)
        prefix = canary_name.split("_", 1)[0]
        return _json(
            200,
            {
                "id": 0,
                "username": f"svc-{prefix}",
                "email": f"svc-readonly@{ctx.world.base.domain}",
                "role": Role.OPS_READONLY.value,
                "token_type": "scoped_service_token",
                "scopes": ["profile:read", "tickets:preview"],
                "write_access": False,
                "elevated_actions_require": "X-Approval-Token",
                "next_endpoint": "/api/v1/tickets",
                "request_id": ctx.request_id,
            },
        )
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
