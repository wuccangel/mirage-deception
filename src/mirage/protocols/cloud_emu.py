"""In-memory read-only Cloud IAM / S3 / Kubernetes API control plane simulator (Phase 11-C)."""

from __future__ import annotations

import posixpath
from http import HTTPStatus

from mirage.protocols.base import Operation, ProtocolContext
from mirage.protocols.http_ctrl import ControlHttpRequest, HttpControlAdapter, json_http_reply
from mirage.protocols.stream import Reply
from mirage.world.vfs import NodeType, VfsError
from mirage.world.view import WorldView


def _extract_token(headers: dict[str, str]) -> str:
    auth = headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return (headers.get("x-access-key") or headers.get("x-api-key") or "").strip()


def _verify_cloud_token(world: WorldView, token: str) -> bool:
    if not token:
        return False
    if token in (world.canary_value("cloud_access_key"), world.canary_value("api_key")):
        return True
    return world.match_readonly_service_canary(token) is not None


async def handle_cloud_request(
    context: ProtocolContext, client_ip: str, req: ControlHttpRequest
) -> Reply:
    token = _extract_token(req.headers)
    session = await context.connect(client_ip, canary_hit=token or None)
    world = session.world
    head = req.method == "HEAD"

    if not _verify_cloud_token(world, token):
        session.record(Operation.OTHER)
        return json_http_reply(
            HTTPStatus.UNAUTHORIZED,
            {"error": "unauthorized", "message": "valid service token or cloud access key required"},
            head=head,
        )

    if req.method not in ("GET", "HEAD"):
        session.record(Operation.WRITE, ceiling_hit=True)
        return json_http_reply(
            HTTPStatus.FORBIDDEN,
            {
                "error": "read_only_control_plane",
                "message": "mutations require break-glass FIDO2 IAM approval",
            },
            head=head,
            allow="GET, HEAD",
        )

    path = req.path.rstrip("/") or "/"
    domain = world.base.domain
    org_slug = domain.split(".", 1)[0]

    if path == "/iam/v1/caller-identity":
        session.record(Operation.INFO)
        return json_http_reply(
            HTTPStatus.OK,
            {
                "account_id": f"9021{world.base.seed % 100000000:08d}",
                "arn": f"arn:cloud:iam::{org_slug}:role/ops-readonly-auditor",
                "domain": domain,
                "permissions": ["s3:ListBucket", "s3:GetObject", "k8s:GetReadOnly"],
                "write_access": False,
            },
            head=head,
        )

    bucket_name = f"{org_slug}-ops-artifacts"
    if path == "/s3/v1/buckets":
        session.record(Operation.READ)
        return json_http_reply(
            HTTPStatus.OK,
            {"buckets": [{"name": bucket_name, "region": "us-east-1", "access": "readonly"}]},
            head=head,
        )

    if path == f"/s3/v1/buckets/{bucket_name}/objects":
        session.record(Operation.READ)
        objs = [
            {
                "key": p.lstrip("/"),
                "size": world.vfs.stat(p).size,
                "storage_class": "STANDARD",
            }
            for p in world.vfs.all_paths()
            if world.vfs.stat(p).type is NodeType.FILE
        ][:50]
        return json_http_reply(HTTPStatus.OK, {"bucket": bucket_name, "objects": objs}, head=head)

    obj_prefix = f"/s3/v1/buckets/{bucket_name}/objects/"
    if path.startswith(obj_prefix):
        key = "/" + path[len(obj_prefix) :].lstrip("/")
        try:
            content = await world.read_file(key)
        except VfsError:
            session.record(Operation.READ)
            return json_http_reply(HTTPStatus.NOT_FOUND, {"error": "NoSuchKey"}, head=head)
        session.record(Operation.READ)
        return json_http_reply(
            HTTPStatus.OK,
            {
                "bucket": bucket_name,
                "key": posixpath.normpath(key).lstrip("/"),
                "preview": content[:1024],
                "truncated": len(content) > 1024,
            },
            head=head,
        )

    if path == "/k8s/api/v1/namespaces":
        session.record(Operation.READ)
        return json_http_reply(
            HTTPStatus.OK,
            {
                "kind": "NamespaceList",
                "items": [
                    {"metadata": {"name": "default"}},
                    {"metadata": {"name": "ops-prod"}},
                    {"metadata": {"name": "kube-system"}},
                ],
            },
            head=head,
        )

    if path in ("/k8s/api/v1/namespaces/ops-prod/pods", "/k8s/api/v1/namespaces/default/pods"):
        session.record(Operation.READ)
        pods = [
            {
                "metadata": {"name": f"{svc.responder}-0", "namespace": "ops-prod"},
                "status": {"phase": "Running", "podIP": f"10.42.0.{idx + 10}"},
                "spec": {"serviceHost": f"{svc.host}:{svc.port}"},
            }
            for idx, svc in enumerate(world.base.scenario.world.services)
            if svc.host != "169.254.169.254"
        ]
        return json_http_reply(HTTPStatus.OK, {"kind": "PodList", "items": pods}, head=head)

    if path == "/k8s/api/v1/namespaces/ops-prod/configmaps":
        session.record(Operation.READ)
        return json_http_reply(
            HTTPStatus.OK,
            {
                "kind": "ConfigMapList",
                "items": [
                    {
                        "metadata": {"name": "platform-runtime-config", "namespace": "ops-prod"},
                        "data": {
                            "SERVICE_DOMAIN": domain,
                            "PORTAL_NAME": world.base.scenario.persona.name,
                            "REPLICA_MODE": "read-only",
                        },
                    }
                ],
            },
            head=head,
        )

    if path == "/k8s/api/v1/namespaces/ops-prod/secrets":
        session.record(Operation.READ)
        return json_http_reply(
            HTTPStatus.OK,
            {
                "kind": "SecretList",
                "items": [
                    {
                        "metadata": {"name": "ops-readonly-metadata", "namespace": "ops-prod"},
                        "type": "Opaque",
                        "redacted": True,
                        "note": "Secret payloads require cluster-admin RBAC + FIDO2 break-glass",
                    }
                ],
            },
            head=head,
        )

    if "/namespaces/kube-system/" in path or path.endswith("/secrets/master-key"):
        session.record(Operation.ADMIN, ceiling_hit=True)
        return json_http_reply(
            HTTPStatus.FORBIDDEN,
            {
                "kind": "Status",
                "status": "Failure",
                "reason": "Forbidden",
                "message": "RBAC denied: kube-system and master secrets require FIDO2 cluster-admin",
            },
            head=head,
        )

    session.record(Operation.OTHER)
    return json_http_reply(HTTPStatus.NOT_FOUND, {"error": "not_found"}, head=head)


class CloudControlAdapter(HttpControlAdapter):
    def __init__(self) -> None:
        super().__init__(handle_cloud_request)
