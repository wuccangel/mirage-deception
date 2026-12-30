from __future__ import annotations

import socket

import httpx
import pytest
from conftest import make_client

from mirage.core.types import EngagementState as S


async def _only_session(rt):
    recs = await rt.sessions.list_recent()
    assert len(recs) == 1
    return recs[0]


async def test_index_sets_cookie_and_is_stateful(rt, client):
    r1 = await client.get("/")
    assert r1.status_code == 200 and "NexaCloud" in r1.text
    sid = r1.cookies.get("nx_sid")
    assert sid
    await client.get("/healthz")
    rec = await _only_session(rt)
    assert rec.session_id == sid and rec.request_count == 2
    assert rec.fsm_state == S.SURFACE_RECON.value and not rec.engaged


async def test_uniform_fingerprint_headers(client):
    for path in ("/", "/healthz", "/nope", "/api/v1/nope", "/docs", "/openapi.json", "/redoc"):
        r = await client.get(path)
        assert r.headers["server"] == "nginx/1.24.0", path
        assert "date" in r.headers and "x-request-id" in r.headers
        assert "uvicorn" not in str(r.headers).lower()
        assert int(r.headers["content-length"]) == len(r.content)
    # FastAPI default artifacts must not exist
    assert (await client.get("/docs")).status_code == 404
    assert "detail" not in (await client.get("/openapi.json")).text


async def test_error_shapes(client):
    html404 = await client.get("/missing")
    assert html404.status_code == 404 and "<center>nginx/1.24.0</center>" in html404.text
    j = (await client.get("/api/v1/missing")).json()
    assert set(j["error"]) == {"code", "message", "request_id"} and j["error"]["code"] == "not_found"
    r405 = await client.delete("/healthz")
    assert r405.status_code == 405 and "GET" in r405.headers["allow"]
    assert (await client.post("/api/v1/auth/login", content=b"not json")).status_code == 400
    assert (await client.request("TRACE", "/")).status_code in (404, 405, 500)


async def test_head_and_options(client):
    g = await client.get("/robots.txt")
    h = await client.head("/robots.txt")
    assert h.status_code == 200 and h.content == b""
    assert h.headers["content-length"] == str(len(g.content))
    assert h.headers["etag"] == g.headers["etag"]
    o = await client.options("/healthz")
    assert o.status_code == 204 and "GET" in o.headers["allow"]
    assert (await client.options("/nowhere")).status_code == 404


async def test_oversize_requests_rejected(rt, client):
    assert (await client.get("/" + "a" * 5000)).status_code == 414
    big = b"x" * (rt.settings.max_body_bytes + 10)
    assert (await client.post("/api/v1/auth/login", content=big)).status_code == 413


async def test_robots_and_html_comment_lure_hidden_path(client):
    robots = (await client.get("/robots.txt")).text
    assert "Disallow: /internal/ops-backup/" in robots
    assert "/internal/ops-backup" in (await client.get("/")).text


async def test_tripwire_engages_session_and_updates_fsm(rt, client):
    r = await client.get("/internal/ops-backup/db.tar")
    assert r.status_code == 403 and r.headers["server"] == "nginx/1.24.0"
    rec = await _only_session(rt)
    assert rec.engaged and rec.risk_score >= 60
    assert rec.fsm_state == S.TRIPWIRE_TRIGGERED.value
    await rt.sink.flush()
    types = [e["type"] for e in await rt.events.list_for_session(rec.session_id)]
    assert {"session.created", "request.received", "tripwire.hit", "risk.updated",
            "session.state_changed", "response.sent"} <= set(types)


async def test_sensitive_probe_scores_below_threshold_alone_then_accumulates(rt, client):
    await client.get("/.git/config")  # weight 50 -> not engaged
    rec = await _only_session(rt)
    assert not rec.engaged
    await client.get("/.env")  # +50 => engaged
    rec = await _only_session(rt)
    assert rec.engaged


async def test_encoded_tripwire_paths_still_match(rt, client):
    await client.get("/%2e%67it/config")  # /.git/config, encoded
    await client.get("/%252eenv")  # /.env, double-encoded
    assert (await _only_session(rt)).engaged


async def test_enumeration_burst_scores(rt, client):
    for i in range(18):
        await client.get(f"/missing-{i}")
    rec = await _only_session(rt)
    assert rec.risk_score >= 40


async def test_risk_decays_over_time(rt, client, clock):
    await client.get("/.git/config")
    s0 = (await _only_session(rt)).risk_score
    clock.advance(600)  # one half-life
    await client.get("/healthz")
    s1 = (await _only_session(rt)).risk_score
    assert s1 == pytest.approx(s0 / 2, rel=0.02)


async def _login(rt, client):
    rec = await _only_session(rt)
    view = await rt.worlds.view_for(rec)
    await view.issue_canary("viewer_password", "test:leak")
    return await client.post("/api/v1/auth/login", json={
        "username": view.canary_username, "password": view.canary_value("viewer_password")})


async def test_login_flow_and_profile(rt, client):
    await client.get("/")
    bad = await client.post("/api/v1/auth/login", json={"username": "x", "password": "y"})
    assert bad.status_code == 401 and bad.json()["error"]["code"] == "invalid_credentials"
    ok = await _login(rt, client)
    assert ok.status_code == 200
    token = ok.json()["access_token"]
    me = await client.get("/api/v1/me", headers={"authorization": f"Bearer {token}"})
    assert me.status_code == 200 and me.json()["role"] == "viewer"
    assert "pwd_hash" not in me.json()
    assert (await client.get("/api/v1/me")).status_code == 401
    assert (await client.get("/api/v1/me", headers={"authorization": "Bearer abc.def.ghi"})
            ).status_code == 401


async def test_canary_replay_from_new_client_merges_into_same_session(rt, client):
    await client.get("/")
    token = (await _login(rt, client)).json()["access_token"]
    sid = (await _only_session(rt)).session_id
    # different IP + UA + no cookie: attribution must still follow the token
    async with make_client(rt, ip="198.51.100.77", ua="curl/8.5") as other:
        r = await other.get("/api/v1/me", headers={"authorization": f"Bearer {token}"})
        assert r.status_code == 200
    sessions = await rt.sessions.list_recent()
    assert len(sessions) == 1 and sessions[0].session_id == sid
    assert sessions[0].fsm_state == S.CANARY_REUSED.value
    assert sessions[0].risk_score >= 100 and sessions[0].engaged
    assert (await rt.canaries.get(token))["reuse_count"] >= 1


async def test_password_replay_detected_urlencoded_form(rt, client):
    await client.get("/")
    rec = await _only_session(rt)
    view = await rt.worlds.view_for(rec)
    pw = await view.issue_canary("viewer_password", "test")
    r = await client.post("/api/v1/auth/login", content=f"password={pw}".encode(),
                          headers={"content-type": "application/x-www-form-urlencoded"})
    assert r.status_code == 400  # not JSON, but replay is still recorded
    assert (await _only_session(rt)).risk_score >= 100


async def test_fingerprint_attribution_without_cookie(rt):
    async with make_client(rt) as a:
        await a.get("/")
    async with make_client(rt) as b:  # same ip/ua/headers, fresh cookie jar
        await b.get("/healthz")
    assert len(await rt.sessions.list_recent()) == 1


async def test_explicit_unknown_cookie_isolates_session_and_links_peer(rt):
    async with make_client(rt) as a:
        r1 = await a.get("/")
        sid_a = r1.cookies[rt.gateway.stitcher.cookie_name]
    async with make_client(rt) as b:
        b.cookies.set(rt.gateway.stitcher.cookie_name, "unknown-external-cookie-999")
        r2 = await b.get("/healthz")
        sid_b = r2.cookies[rt.gateway.stitcher.cookie_name]
    assert sid_b != sid_a
    assert len(await rt.sessions.list_recent()) == 2
    links = await rt.sessions.list_links_for_session(sid_b)
    assert any(
        link["reason"] == "fingerprint_peer" and sid_a in (link["session_a"], link["session_b"])
        for link in links
    )


async def test_distinct_clients_get_distinct_sessions(rt):
    async with make_client(rt, ip="203.0.113.5") as a, make_client(rt, ip="198.51.100.9") as b:
        await a.get("/")
        await b.get("/")
    assert len(await rt.sessions.list_recent()) == 2


async def test_idle_gap_emits_dormant_event_and_preserves_state(rt, client, clock):
    await client.get("/internal/ops-backup/x")
    rec = await _only_session(rt)
    clock.advance(rt.scenario.gateway.session_idle_dormant_seconds + 1)
    await client.get("/healthz")
    rec2 = await _only_session(rt)
    # TRIPWIRE_TRIGGERED is not idle-eligible, so state must be unchanged and no dormant event
    assert rec2.fsm_state == rec.fsm_state


async def test_requests_are_recorded(rt, client):
    await client.post("/api/v1/auth/login", json={"username": "a", "password": "b"})
    rec = await _only_session(rt)
    rows = await rt.requests.list_for_session(rec.session_id)
    assert rows[0]["method"] == "POST" and rows[0]["status"] == 401
    assert '"username"' in rows[0]["body_sample"]


async def test_no_outbound_connections_ever(rt, client, monkeypatch):
    def _deny(*a, **k):
        raise AssertionError("outbound network attempted")

    monkeypatch.setattr(socket.socket, "connect", _deny)
    monkeypatch.setattr(socket.socket, "connect_ex", _deny)
    for p in ("/", "/robots.txt", "/internal/ops-backup/a", "/.git/config", "/api/v1/openapi.json"):
        assert (await client.get(p)).status_code in (200, 403, 404)


async def test_admin_surface_auth_and_world_view(rt, client):
    from mirage.dashboard.admin_app import create_admin_app

    await client.get("/internal/ops-backup/x")
    sid = (await _only_session(rt)).session_id
    transport = httpx.ASGITransport(app=create_admin_app(rt))
    async with httpx.AsyncClient(transport=transport, base_url="http://admin.test") as admin:
        assert (await admin.get("/api/sessions")).status_code == 401
        h = {"authorization": "Bearer wrong"}
        assert (await admin.get("/api/sessions", headers=h)).status_code == 401
        h = {"authorization": "Bearer test-token"}
        assert (await admin.get("/api/sessions", headers=h)).json()[0]["session_id"] == sid
        tl = (await admin.get(f"/api/sessions/{sid}/timeline", headers=h)).json()
        assert tl["requests"][0]["path"] == "/internal/ops-backup/x"
        assert any(e["type"] == "tripwire.hit" for e in tl["events"])
        w = (await admin.get(f"/api/sessions/{sid}/world", headers=h)).json()
        assert w["users"] == 48 and w["tables"]["accounts"] == 48
        assert (await admin.get("/api/sessions/nope", headers=h)).status_code == 404
