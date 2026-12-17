"""Authenticated, session-scoped WAF policy controls and audit history."""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest
from conftest import make_client

from mirage.config.scenario import WafCfg
from mirage.config.settings import Settings
from mirage.core.types import EventType
from mirage.dashboard.admin_app import create_admin_app
from mirage.runtime import Runtime


def _admin(rt):
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_admin_app(rt)),
        base_url="http://admin.test",
        headers={"Authorization": "Bearer test-token"},
    )


@pytest.fixture
async def admin(rt):
    async with _admin(rt) as client:
        yield client


async def _session(client, rt):
    response = await client.get("/healthz")
    assert response.status_code == 200
    return response.cookies[rt.gateway.stitcher.cookie_name]


async def _change(admin, sid, mode):
    response = await admin.post(f"/api/sessions/{sid}/policy", json={"waf_mode": mode})
    assert response.status_code == 200
    return response.json()


async def _sample(client):
    return await client.get("/healthz", params={"label": "{{invoice_name}}"})


async def test_admin_only_and_strict_policy_validation(admin, rt, client):
    sid = await _session(client, rt)
    base = f"/api/sessions/{sid}"
    body = {"waf_mode": "strict"}
    async with _admin(rt) as unauthorized:
        unauthorized.headers.clear()
        assert (await unauthorized.get(base + "/policies")).status_code == 401
        assert (await unauthorized.post(base + "/policy", json=body)).status_code == 401
    assert (await admin.get("/api/sessions/missing/policies")).status_code == 404
    assert (await admin.post("/api/sessions/missing/policy", json=body)).status_code == 404
    for invalid in ({}, {"waf_mode": False}, {"waf_mode": "bad"}, {**body, "extra": 1}):
        assert (await admin.post(base + "/policy", json=invalid)).status_code == 422
    for limit in (0, 201):
        assert (await admin.get(f"{base}/policies?limit={limit}")).status_code == 422
    # The target and admin apps must never share policy routes.
    assert (await client.post(base + "/policy", json=body)).status_code == 404
    snapshot = (await admin.get(base + "/policies")).json()
    assert snapshot["waf_mode"] is None and snapshot["history"] == []


async def test_switch_is_isolated_and_uses_effective_mode_in_audits(admin, rt, client):
    sid = await _session(client, rt)
    async with make_client(rt, ip="198.51.100.17") as other:
        other_sid = await _session(other, rt)
        assert sid != other_sid
        assert (await _sample(client)).status_code == 200
        for mode in ("permissive", "balanced", "strict"):
            policy = await _change(admin, sid, mode)
            assert policy["waf_mode"] == policy["effective_mode"] == mode
            assert policy["scenario_mode"] == "off"
        blocked = await _sample(client)
        assert blocked.status_code == 403
        assert (await _sample(other)).status_code == 200
        assert rt.scenario.gateway.waf.mode == "off"
        assert await rt.sessions.list_policy_decisions(other_sid, 10) == []

    # Repeating the same setting does not append a duplicate decision or event.
    same = await _change(admin, sid, "strict")
    assert len(same["history"]) == 3
    snapshot = (await admin.get(f"/api/sessions/{sid}/policies?limit=2")).json()
    assert [d["waf_mode"] for d in snapshot["history"]] == ["strict", "balanced"]
    events = (await admin.get(f"/api/sessions/{sid}/timeline")).json()["events"]
    updates = [
        json.loads(e["payload_json"]) for e in events if e["type"] == EventType.POLICY_UPDATED
    ]
    assert len(updates) == 3
    assert updates[-1] == {
        "decision_id": same["history"][0]["id"],
        "source": "admin",
        "waf_mode": "strict",
        "previous_mode": "balanced",
        "effective_mode": "strict",
    }
    [event] = [e for e in events if e["type"] == EventType.WAF_BLOCKED]
    assert event["event_id"] == blocked.headers["x-waf-event-id"]
    assert json.loads(event["payload_json"])["mode"] == "strict"


async def test_explicit_off_and_reset_to_scenario_are_distinct(rt, admin, client):
    rt.scenario.gateway.waf = WafCfg(mode="balanced")
    sid = await _session(client, rt)
    assert (await _sample(client)).status_code == 403
    pinned = await _change(admin, sid, "off")
    assert pinned["effective_mode"] == pinned["waf_mode"] == "off"
    assert (await _sample(client)).status_code == 200
    reset = await _change(admin, sid, None)
    assert reset["waf_mode"] is None and reset["effective_mode"] == "balanced"
    assert [d["waf_mode"] for d in reset["history"]] == [None, "off"]
    assert (await _sample(client)).status_code == 403
    assert (await _change(admin, sid, None))["history"] == reset["history"]


async def test_policy_survives_restart_and_reset_follows_new_default(tmp_path, scenario, clock):
    settings = Settings(
        db_path=tmp_path / "restart.db",
        realistic_latency_enabled=False,
        admin_token="test-token",
        llm_enabled=False,
        _env_file=None,
    )
    for step in range(3):
        if step == 2:
            scenario.gateway.waf = WafCfg(mode="balanced")
        runtime = Runtime(settings, scenario, clock)
        await runtime.start()
        try:
            async with make_client(runtime) as target, _admin(runtime) as admin:
                sid = await _session(target, runtime)
                if step == 0:
                    await _change(admin, sid, "strict")
                elif step == 1:
                    assert (await _sample(target)).status_code == 403
                    await _change(admin, sid, None)
                    assert (await _sample(target)).status_code == 200
                else:
                    policy = (await admin.get(f"/api/sessions/{sid}/policies")).json()
                    assert policy["effective_mode"] == "balanced"
                    assert policy["waf_mode"] is None
                    assert policy["history"][0]["effective_mode"] == "off"
                    assert (await _sample(target)).status_code == 403
        finally:
            await runtime.stop()


async def test_concurrent_identical_updates_commit_once(rt, admin, client):
    sid = await _session(client, rt)
    await asyncio.gather(*(_change(admin, sid, "strict") for _ in range(6)))
    assert len(await rt.sessions.list_policy_decisions(sid, 10)) == 1
    assert (await _sample(client)).status_code == 403


async def test_change_waits_for_in_flight_dispatch(rt, admin, client, monkeypatch):
    sid = await _session(client, rt)
    started = asyncio.Event()
    release = asyncio.Event()
    original = rt.orchestrator.process

    async def pause_dispatch(**kwargs):
        started.set()
        await release.wait()
        return await original(**kwargs)

    monkeypatch.setattr(rt.orchestrator, "process", pause_dispatch)
    in_flight = asyncio.create_task(_sample(client))
    await asyncio.wait_for(started.wait(), timeout=5)
    update = asyncio.create_task(_change(admin, sid, "strict"))
    try:
        # Other session work and database reads remain possible during dispatch.
        async with make_client(rt, ip="198.51.100.12") as other:
            monkeypatch.setattr(rt.orchestrator, "process", original)
            await _session(other, rt)
        assert not update.done()
        assert await rt.sessions.list_policy_decisions(sid, 1) == []
    finally:
        release.set()
        response, policy = await asyncio.gather(in_flight, update)
    assert response.status_code == 200 and policy["effective_mode"] == "strict"
    assert (await _sample(client)).status_code == 403


async def test_session_detail_has_policy_controls(admin):
    html = (await admin.get("/")).text
    for element in ("waf-form", "waf-mode", "waf-apply", "waf-status", "waf-history"):
        assert f'id="{element}"' in html
    js = (await admin.get("/static/app.js")).text
    assert '"policy.updated"' in js and '"waf.blocked"' in js
