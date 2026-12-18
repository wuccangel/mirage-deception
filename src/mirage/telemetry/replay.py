"""Session JSONL replay export with sensitive header redaction (P3-A3)."""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import datetime
from typing import Any

from mirage.core.clues import observation_labels
from mirage.core.types import EventType

SENSITIVE_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-approval-token",
        "x-auth-token",
        "x-cloud-access-key",
        "x-csrf-token",
    }
)


def _parse_ts_key(raw: Any) -> float:
    if not isinstance(raw, str) or not raw:
        return 0.0
    text = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    try:
        return datetime.fromisoformat(text).timestamp()
    except ValueError:
        return 0.0


def _parse_json(raw: Any, default: Any) -> Any:
    if isinstance(raw, (dict, list)):
        return raw
    if isinstance(raw, str) and raw:
        try:
            return json.loads(raw)
        except ValueError:
            return default
    return default


def redact_headers(headers: dict[str, Any]) -> dict[str, str]:
    """Return a copy of ``headers`` with sensitive authentication values redacted."""
    out: dict[str, str] = {}
    for key, value in headers.items():
        lk = str(key).lower()
        val_str = str(value)
        if lk in SENSITIVE_HEADERS or "token" in lk or "secret" in lk or "password" in lk:
            if lk in {"authorization", "proxy-authorization"} and " " in val_str:
                scheme = val_str.split(" ", 1)[0]
                out[lk] = f"{scheme} ***redacted***"
            else:
                out[lk] = "***redacted***"
        else:
            out[lk] = val_str
    return out


def redact_observation(row: dict[str, Any]) -> dict[str, Any]:
    if row.get("type") != EventType.CLUE_OBSERVED:
        return row
    payload = _parse_json(row.get("payload_json", row.get("payload")), {})
    labels = observation_labels(payload) if isinstance(payload, dict) else {}
    clean = dict(row)
    if "payload_json" in clean:
        clean["payload_json"] = json.dumps(labels)
    if "payload" in clean:
        clean["payload"] = labels
    return clean


def iter_replay_records(
    requests: list[dict[str, Any]],
    events: list[dict[str, Any]],
    *,
    session_meta: dict[str, Any] | None = None,
) -> Iterator[dict[str, Any]]:
    """Yield chronological replay records merging session metadata, requests, and events."""
    if session_meta is not None:
        yield {"record_type": "session", **session_meta}

    merged: list[tuple[float, int, int, dict[str, Any]]] = []
    for idx, req in enumerate(requests):
        hdrs = _parse_json(req.get("headers_json", req.get("headers")), {})
        intents = _parse_json(req.get("intents_json", req.get("intents")), [])
        rec: dict[str, Any] = {
            "record_type": "request",
            "id": req.get("id", idx),
            "session_id": req.get("session_id"),
            "ts": req.get("ts"),
            "method": req.get("method"),
            "path": req.get("path"),
            "query": req.get("query"),
            "headers": redact_headers(hdrs) if isinstance(hdrs, dict) else {},
            "body_sample": req.get("body_sample"),
            "status": req.get("status"),
            "resp_bytes": req.get("resp_bytes"),
            "latency_ms": req.get("latency_ms"),
            "tier": req.get("tier"),
            "intents": intents if isinstance(intents, list) else [],
            "chain_stage": req.get("chain_stage"),
        }
        merged.append((_parse_ts_key(req.get("ts")), 0, int(req.get("id") or idx), rec))

    for idx, raw_event in enumerate(events):
        ev = redact_observation(raw_event)
        payload = _parse_json(ev.get("payload_json", ev.get("payload")), {})
        rec = {
            "record_type": "event",
            "id": ev.get("id", idx),
            "event_id": ev.get("event_id"),
            "session_id": ev.get("session_id"),
            "ts": ev.get("ts"),
            "type": ev.get("type"),
            "payload": payload if isinstance(payload, dict) else {},
        }
        merged.append((_parse_ts_key(ev.get("ts")), 1, int(ev.get("id") or idx), rec))

    merged.sort(key=lambda item: (item[0], item[1], item[2]))
    for _, _, _, record in merged:
        yield record


def export_session_jsonl(
    requests: list[dict[str, Any]],
    events: list[dict[str, Any]],
    *,
    session_meta: dict[str, Any] | None = None,
) -> str:
    """Serialize a merged chronological session timeline to newline-delimited JSON."""
    lines = [
        json.dumps(rec, ensure_ascii=False, separators=(",", ":"))
        for rec in iter_replay_records(requests, events, session_meta=session_meta)
    ]
    return "\n".join(lines) + ("\n" if lines else "")
