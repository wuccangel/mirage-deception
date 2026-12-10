"""Process orchestration: target (:8080) and admin (:9090) as two isolated uvicorn servers."""

from __future__ import annotations

import asyncio

import uvicorn

from mirage.config.settings import Settings
from mirage.core.types import DeploymentMode
from mirage.dashboard.admin_app import create_admin_app
from mirage.gateway.target_app import create_target_app
from mirage.runtime import Runtime


def _server(app: object, host: str, port: int) -> uvicorn.Server:
    cfg = uvicorn.Config(
        app, host=host, port=port, log_level="warning",
        server_header=False, date_header=False, access_log=False,
    )
    return uvicorn.Server(cfg)


async def serve(settings: Settings) -> None:
    if settings.mode is DeploymentMode.PROXY:
        raise SystemExit("MIRAGE_MODE=proxy is currently deferred (decision D-P3); use 'standalone'.")
    rt = Runtime(settings)
    await rt.start()
    target = _server(create_target_app(rt), settings.target_host, settings.target_port)
    admin = _server(create_admin_app(rt), settings.admin_host, settings.admin_port)
    print(f"[mirage] target  http://{settings.target_host}:{settings.target_port}")
    print(f"[mirage] admin   http://{settings.admin_host}:{settings.admin_port} (Bearer token)")
    try:
        await asyncio.gather(target.serve(), admin.serve())
    finally:
        await rt.stop()
