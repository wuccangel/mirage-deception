"""Blue-team admin console surface (127.0.0.1:9090): UI, REST API, and live WebSocket."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from fastapi import Depends, FastAPI
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from jinja2 import FileSystemLoader, StrictUndefined
from jinja2.sandbox import SandboxedEnvironment

from mirage.dashboard.api import register_api_routes
from mirage.dashboard.auth import make_auth_dependency
from mirage.dashboard.ws import register_ws_routes

if TYPE_CHECKING:
    from mirage.runtime import Runtime

_DASHBOARD_DIR = Path(__file__).resolve().parent
_TEMPLATES_DIR = _DASHBOARD_DIR / "templates"
_STATIC_DIR = _DASHBOARD_DIR / "static"


def create_admin_app(rt: Runtime) -> FastAPI:
    app = FastAPI(title="Mirage Admin", docs_url=None, redoc_url=None, openapi_url=None)
    require_auth = make_auth_dependency(rt.settings.admin_token)
    auth_deps = [Depends(require_auth)]

    env = SandboxedEnvironment(
        loader=FileSystemLoader(str(_TEMPLATES_DIR)),
        autoescape=True,
        undefined=StrictUndefined,
    )

    if _STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="dashboard-static")

    @app.get("/", response_class=HTMLResponse)
    async def console_index() -> HTMLResponse:
        tmpl = env.get_template("index.html")
        html = tmpl.render(
            scenario_name=rt.scenario.persona.name,
            target_port=rt.settings.target_port,
        )
        return HTMLResponse(content=html)

    register_api_routes(app, rt, auth_deps)
    register_ws_routes(app, rt)
    return app
