"""Evidence reads and revocation are authenticated blue-team operations only."""

import asyncio
import json

import httpx
import pytest
from conftest import make_client

from mirage.core.events import TelemetryEvent
from mirage.core.types import EventType
from mirage.dashboard.admin_app import create_admin_app


@pytest.fixture
async def admin(rt):
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_admin_app(rt)),
        base_url="http://admin.test",
        headers={"Authorization": "Bearer test-token"},
    ) as client:
        yield client


async def _path(rt, client):
    first = await client.get("/healthz")
    sid = first.cookies[rt.gateway.stitcher.cookie_name]
    return sid, f"/api/sessions/{sid}/clues"


async def test_clue_panel_contains_no_embedded_session_data(admin, client, rt):
    sid, _ = await _path(rt, client)
    admin.headers.clear()
    page = (await admin.get("/")).text
    assert sid not in page and page.index("/static/clues.js") < page.index("/static/app.js")
    assert 'id="clue-rows"' in page and 'id="clue-events"' in page
    script = (await admin.get("/static/clues.js")).text
    assert "innerHTML" not in script and "payload_json" not in script


async def test_general_timeline_and_jsonl_hide_observation_digest(admin, client, rt):
    sid, _ = await _path(rt, client)
    timeline = (await admin.get(f"/api/sessions/{sid}/timeline")).json()
    [obs] = [e for e in timeline["events"] if e["type"] == "clue.observed"]
    labels = {"clue_id": "public.health", "surface": "http"}
    assert json.loads(obs["payload_json"]) == labels
    export = (await admin.get(f"/api/export/{sid}.jsonl")).text
    records = [json.loads(line) for line in export.splitlines()]
    [entry] = [e for e in records if e.get("type") == "clue.observed"]
    assert entry["payload"] == labels
    assert all(row["type"] != "clue.observed" for row in await rt.events.scoring_events(sid))
    raw = await rt.events.list_for_session(sid)
    [stored] = [e for e in raw if e["type"] == "clue.observed"]
    assert "digest" in json.loads(stored["payload_json"])


async def test_surface_and_access_controls(admin, client, rt):
    _, base = await _path(rt, client)
    admin.headers.clear()
    for path in (base, base + "/history"):
        assert (await admin.get(path)).status_code == 401
        assert (await client.get(path)).status_code == 404
    revoke = base + "/public.health/revoke"
    assert (await admin.post(revoke)).status_code == 401
    assert (await client.post(revoke)).status_code == 404


async def test_revocation_concurrency_expiry_and_session_scope(admin, client, rt, clock):
    _, path = await _path(rt, client)
    before = (await admin.get(path)).json()
    async with make_client(rt, ip="192.0.2.15") as other:
        _, other_path = await _path(rt, other)
    revoke = path + "/public.health/revoke"
    responses = await asyncio.gather(*(admin.post(revoke) for _ in range(6)))
    assert all(response.status_code == 200 for response in responses)
    first = responses[0].json()
    assert first["coverage"] == before["coverage"]
    assert sum(row["state"] == "revoked" for row in first["items"]) == 1
    second = (await admin.get(other_path)).json()
    assert all(row["state"] != "revoked" for row in second["items"])
    history = (await admin.get(path + "/history")).json()["items"]
    assert sum(row["type"] == "clue.revoked" for row in history) == 1
    assert (await admin.post(path + "/missing/revoke")).status_code == 404
    clock.advance(86400)
    assert (await admin.post(path + "/public.portal/revoke")).status_code == 409
    assert (await admin.post(revoke)).status_code == 200
    assert (await client.get("/healthz")).json() == {"status": "ok"}


async def test_clue_replay_cursor_and_redaction(admin, client, rt):
    sid, path = await _path(rt, client)
    for kind in (EventType.CANARY_REUSED, EventType.CLUE_OBSERVED, EventType.CANARY_ISSUED):
        rt.bus.publish(
            TelemetryEvent(
                session_id=sid,
                ts=rt.clock.iso_now(),
                type=kind,
                payload={
                    "clue_id": "private-sample",
                    "surface": "private-sample",
                    "token": "secret",
                },
            )
        )
    first = (await admin.get(path + "/history?limit=2")).json()
    await client.get("/")
    second = (await admin.get(path + f"/history?limit=2&before={first['next_before']}")).json()
    combined = first["items"] + second["items"]
    ids = [x["id"] for x in combined]
    assert ids == sorted(set(ids), reverse=True) and len(ids) == 4
    assert combined[-1]["clue_id"] == "public.health" and second["next_before"] is None
    assert combined[1]["clue_id"] is combined[1]["surface"] is None
    for raw in ("private-sample", "secret", "digest", "payload_json"):
        assert raw not in json.dumps(combined)
    for query in ("limit=0", "limit=201", "before=0", "before=9223372036854775808"):
        assert (await admin.get(path + "/history?" + query)).status_code == 422
    assert (await admin.get("/api/sessions/missing/clues")).status_code == 404
    assert (await admin.get("/api/sessions/missing/clues/history")).status_code == 404
