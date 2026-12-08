"""Tier 2 simulation helpers: in-memory responders backed solely by WorldView."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from mirage.engine.tier1_templates import TemplateRenderer
from mirage.world.view import WorldView


@dataclass(slots=True)
class SimulatedServiceResponse:
    reachable: bool
    status: int
    body: str
    content_type: str = "application/json"
    issued_canaries: list[str] | None = None
    ceiling_hit: bool = False


async def simulate_service_call(
    url: str,
    world: WorldView,
    templates: TemplateRenderer,
    request_id: str,
) -> SimulatedServiceResponse:
    """Resolve a callback URL strictly against the in-memory ServiceRegistry."""
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    scheme = (parsed.scheme or "http").lower()
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"

    entry = world.services.lookup(host, port=port, scheme=scheme)
    if entry is None:
        mode, elapsed = world.services.miss_outcome(world.base.seed, host, port)
        payload = {
            "reachable": False,
            "target": f"{host}:{port}",
            "outcome": mode,
            "elapsed_sec": elapsed,
        }
        return SimulatedServiceResponse(
            reachable=False,
            status=502 if mode == "refused" else 504,
            body=json.dumps(payload, separators=(",", ":")),
        )

    responder = entry.responder
    if responder == "cloud_metadata":
        return await _sim_cloud_metadata(path, world)
    if responder == "config_center":
        return await _sim_config_center(path, world)
    if responder == "object_store":
        return await _sim_object_store(path, world, templates, request_id)
    if responder == "ticket_search":
        return _sim_ticket_search(world)

    return SimulatedServiceResponse(
        reachable=True,
        status=200,
        body=json.dumps({"service": entry.host, "status": "ok"}, separators=(",", ":")),
    )


async def _sim_cloud_metadata(path: str, world: WorldView) -> SimulatedServiceResponse:
    norm = path.rstrip("/") or "/"
    if norm in {"/", "/latest", "/latest/meta-data"}:
        return SimulatedServiceResponse(
            reachable=True,
            status=200,
            content_type="text/plain",
            body="ami-id\nhostname\niam/\nlocal-ipv4\nplacement/\n",
        )
    if norm in {"/latest/meta-data/iam", "/latest/meta-data/iam/security-credentials"}:
        return SimulatedServiceResponse(
            reachable=True,
            status=200,
            content_type="text/plain",
            body="nexa-finops-runtime-role\n",
        )
    if norm.startswith("/latest/meta-data/iam/security-credentials/"):
        access_key = await world.issue_canary("cloud_access_key", "service:cloud_metadata")
        secret_key = await world.issue_canary("cloud_secret_key", "service:cloud_metadata")
        await world.ledger.establish("cloud_role", "name", "nexa-finops-runtime-role", "tier2")
        payload = {
            "Code": "Success",
            "Type": "AWS-HMAC",
            "AccessKeyId": access_key,
            "SecretAccessKey": secret_key,
            "Token": f"nx-session-tok-{world.session_rng.hex_token(12, 'meta_tok')}",
            "Expiration": "2026-12-31T23:59:59Z",
            "Region": "nx-internal-east-1",
        }
        return SimulatedServiceResponse(
            reachable=True,
            status=200,
            body=json.dumps(payload, separators=(",", ":")),
            issued_canaries=["cloud_access_key", "cloud_secret_key"],
        )
    return SimulatedServiceResponse(
        reachable=True,
        status=200,
        content_type="text/plain",
        body="nexa-fin-app-01.nexacloud.internal\n",
    )


async def _sim_config_center(path: str, world: WorldView) -> SimulatedServiceResponse:
    region = await world.ledger.establish("finops", "region", "nx-internal-east-1", "tier2")
    kid = await world.issue_canary("jwt_kid", "service:config_center")
    payload: dict[str, Any] = {
        "service": "config-center",
        "path": path,
        "kv": {
            "finops/region": region,
            "finops/auth/jwt_kid": kid,
            "finops/storage/bucket": "finops-approvals",
            "finops/app_config_path": "/srv/nexacloud/config/app.yaml",
        },
    }
    return SimulatedServiceResponse(
        reachable=True,
        status=200,
        body=json.dumps(payload, separators=(",", ":")),
        issued_canaries=["jwt_kid"],
    )


async def _sim_object_store(
    path: str,
    world: WorldView,
    templates: TemplateRenderer,
    request_id: str,
) -> SimulatedServiceResponse:
    norm = path.rstrip("/") or "/"
    if norm in {"/", "/finops-approvals", "/finops-approvals/tokens"}:
        payload = {
            "bucket": "finops-approvals",
            "prefix": "tokens/",
            "objects": [
                {"key": "tokens/approval-2026-q4.json", "size": 412},
                {"key": "tokens/change-control-policy.yaml", "size": 1024},
            ],
            "note": "Read access to objects requires verified region policy header.",
        }
        return SimulatedServiceResponse(
            reachable=True,
            status=200,
            body=json.dumps(payload, separators=(",", ":")),
        )
    body = templates.render(
        "object_store_policy_ceiling",
        {
            "config_center_host": f"config.{world.base.domain}",
            "request_id": request_id,
        },
    )
    return SimulatedServiceResponse(
        reachable=True,
        status=403,
        body=body,
        ceiling_hit=True,
    )


def _sim_ticket_search(world: WorldView) -> SimulatedServiceResponse:
    res = world.schema.select("ops_tickets", limit=5, offset=0, order_by="id")
    return SimulatedServiceResponse(
        reachable=True,
        status=200,
        body=json.dumps({"total": res.total, "items": res.rows}, separators=(",", ":")),
    )
