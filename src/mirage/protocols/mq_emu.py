"""Local, read-only MQ management views backed by synthetic public statistics."""

from __future__ import annotations

from http import HTTPStatus

from mirage.core.clues import PublicFact
from mirage.protocols.base import Operation, ProtocolSession
from mirage.protocols.mq_http import json_reply, read_request
from mirage.protocols.stream import Command, LoopbackAdapter, Reply

_VHOST = "demo"
_QUEUES = (("demo.reports", 4, 1), ("demo.notifications", 2, 0))
_EXCHANGES = (("demo.events", "topic"), ("demo.jobs", "direct"))


def _totals(ready: int, pending: int) -> dict[str, int]:
    return {
        "messages_ready": ready,
        "messages_unacknowledged": pending,
        "messages": ready + pending,
    }


def _view(session: ProtocolSession, path: bytes) -> object | None:
    if path == b"/api/overview":
        return {
            "cluster_name": session.public_portal.decode("utf-8"),
            "object_totals": {"queues": len(_QUEUES), "exchanges": len(_EXCHANGES)},
            "queue_totals": _totals(
                sum(ready for _, ready, _ in _QUEUES),
                sum(pending for _, _, pending in _QUEUES),
            ),
        }
    if path == b"/api/vhosts":
        return [{"name": _VHOST}]
    if path == b"/api/queues":
        return [
            {"vhost": _VHOST, "name": name, "state": "running", **_totals(ready, pending)}
            for name, ready, pending in _QUEUES
        ]
    if path == b"/api/exchanges":
        return [{"vhost": _VHOST, "name": name, "type": kind} for name, kind in _EXCHANGES]
    return None


def handle_request(session: ProtocolSession, request: Command) -> Reply:
    method, path = request
    if method not in (b"GET", b"HEAD"):
        session.record(Operation.WRITE, ceiling_hit=True)
        return json_reply(HTTPStatus.METHOD_NOT_ALLOWED, {"error": "read_only"})

    view = _view(session, path)
    if view is None:
        session.record(Operation.OTHER)
        return json_reply(HTTPStatus.NOT_FOUND, {"error": "not_found"}, head=method == b"HEAD")
    session.record(Operation.INFO if path == b"/api/overview" else Operation.READ)
    if method == b"GET" and path == b"/api/overview":
        session.observe_public(PublicFact.PORTAL, session.public_portal)
    return json_reply(HTTPStatus.OK, view, head=method == b"HEAD")


class MQAdapter(LoopbackAdapter):
    def __init__(self) -> None:
        error = json_reply(HTTPStatus.BAD_REQUEST, {"error": "bad_request"})
        super().__init__(read_request, handle_request, error.data)
