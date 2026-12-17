"""Admin-only WAF, policy and per-session protocol activity views."""

import json

import httpx
import pytest
from conftest import make_client

from mirage.config.scenario import WafCfg
from mirage.core.types import ProtocolName
from mirage.dashboard.admin_app import create_admin_app
from mirage.protocols.base import Operation, ProtocolContext, ProtocolCounters


@pytest.fixture
async def admin(rt):
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_admin_app(rt)),
        base_url="http://admin.test",
        headers={"Authorization": "Bearer test-token"},
    ) as client:
        yield client


async def test_defense_views_require_admin_and_are_absent_on_target(admin, client):
    admin.headers.clear()
    for path in ("/api/waf/summary", "/api/policies/recent", "/api/sessions/missing/activity"):
        assert (await admin.get(path)).status_code == 401
        assert (await client.get(path)).status_code == 404


async def test_overview_waf_panel_is_a_static_shell(admin):
    admin.headers.clear()
    page = (await admin.get("/")).text
    assert page.index("/static/defense.js") < page.index("/static/app.js")
    for element in ("waf-window", "waf-totals", "waf-trend", "waf-rules", "waf-modes"):
        assert f'id="{element}"' in page
    script = (await admin.get("/static/defense.js")).text
    assert "/api/waf/summary" in script and "innerHTML" not in script


async def test_policy_and_session_activity_panels_are_wired(admin):
    page = (await admin.get("/")).text
    for element in ("policy-recent", "waf-history", "activity-scope", "activity-rows"):
        assert f'id="{element}"' in page
    script = (await admin.get("/static/app.js")).text
    assert '"/activity"' in script and "defensePanel.renderActivity(activity)" in script
    assert 'data.type === "policy.updated"' in script
    assert "defensePanel.appendDecision(data)" in script


async def test_defense_query_validation_and_empty_results(admin):
    assert (await admin.get("/api/waf/summary?window=all")).status_code == 422
    assert (await admin.get("/api/policies/recent?limit=0")).status_code == 422
    assert (await admin.get("/api/policies/recent?limit=101")).status_code == 422
    assert (await admin.get("/api/sessions/missing/activity")).status_code == 404
    assert (await admin.get("/api/policies/recent")).json() == []
    default = (await admin.get("/api/waf/summary")).json()
    assert default["window"] == "1h" and default["blocked"] == 0


async def test_waf_and_protocol_counts_are_scoped_and_categorical(rt, admin, client, clock):
    rt.scenario.gateway.waf = WafCfg(mode="balanced")
    response = await client.get("/healthz", params={"label": "{{invoice_name}}"})
    assert response.status_code == 403
    sid = response.cookies[rt.gateway.stitcher.cookie_name]
    owner = await rt.sessions.get(sid)
    async with make_client(rt, ip="198.51.100.51") as second:
        other = await second.get("/healthz", params={"label": "{{invoice_name}}"})
        other_sid = other.cookies[rt.gateway.stitcher.cookie_name]
    assert sid != other_sid
    start = clock.iso_now()
    contexts = {
        name: ProtocolContext(name, clock, rt.bus, rt.gateway.protocol_world, ProtocolCounters())
        for name in ProtocolName
    }
    for context in contexts.values():
        session = await context.connect(owner.first_ip)
        session.record(Operation.INFO)
        session.record(Operation.WRITE, ceiling_hit=True)
    clock.advance(2)
    again = await contexts[ProtocolName.MQ].connect(owner.first_ip)
    again.record(Operation.READ)
    detail = (await admin.get(f"/api/sessions/{sid}/activity")).json()
    assert detail["actor_id"] == owner.actor_id
    assert detail["http"] == {"requests": 1, "waf_blocked": 1, "first_ts": start, "last_ts": start}
    protocols = {row["name"]: row for row in detail["protocols"]}
    assert set(protocols) == {"redis", "memcached", "mq"}
    for name, row in protocols.items():
        expected = 2 if name == "mq" else 1
        assert row["connections"] == row["via"]["ip"] == expected
        assert row["commands"] == expected + 1
        assert row["ceiling_hits"] == 1 and row["first_ts"] == start
    assert protocols["mq"]["last_ts"] == clock.iso_now()
    isolated = (await admin.get(f"/api/sessions/{other_sid}/activity")).json()
    assert not isolated["protocols"] and isolated["http"]["requests"] == 1
    metrics = (await admin.get("/api/waf/summary?window=15m")).json()
    assert metrics["blocked"] == metrics["affected_sessions"] == 2
    assert metrics["rules"] == [{"rule": "W202", "blocked": 2}]
    assert metrics["modes"] == {"balanced": 2}
    for value in ("invoice_name", owner.first_ip, "headers_json", "payload_json"):
        assert value not in json.dumps([metrics, detail])


async def test_latest_policy_changes_include_resets_without_repeated_decisions(rt, client, admin):
    result = await client.get("/healthz")
    sid = result.cookies[rt.gateway.stitcher.cookie_name]
    for mode in ("strict", "strict", "off", None):
        response = await admin.post(f"/api/sessions/{sid}/policy", json={"waf_mode": mode})
        assert response.status_code == 200
    rows = (await admin.get("/api/policies/recent")).json()
    assert [row["waf_mode"] for row in rows] == [None, "off", "strict"]
    assert all(row["session_id"] == sid and row["source"] == "admin" for row in rows)
    assert rows[0]["id"] > rows[1]["id"] > rows[2]["id"]
    assert (await admin.get("/api/policies/recent?limit=1")).json() == rows[:1]
