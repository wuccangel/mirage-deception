"""Versioned, expiring manual controls and compatibility with existing databases."""

from __future__ import annotations

import asyncio
import sqlite3
from unittest.mock import AsyncMock

import httpx
import pytest
from conftest import make_client
from pydantic import ValidationError

from mirage.dashboard.admin_app import create_admin_app
from mirage.storage.db import Database
from mirage.storage.repos import SessionRepo
from mirage.tarpit.policy_override import SessionPolicyPatch


@pytest.fixture
async def admin(rt):
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_admin_app(rt)),
        base_url="http://admin.test",
        headers={"Authorization": "Bearer test-token"},
    ) as client:
        yield client


async def _path(rt, client):
    health = await client.get("/healthz")
    return "/api/sessions/" + health.cookies[rt.gateway.stitcher.cookie_name]


@pytest.mark.parametrize(
    "invalid",
    [
        {"ttl_seconds": 0},
        {"ttl_seconds": 86401},
        {"ttl_seconds": True},
        {"ttl_seconds": 1, "waf_mode": None},
        {"expected_version": -1},
        {"latency_multiplier": float("nan")},
        {"latency_multiplier": 0.49},
        {"latency_multiplier": 2.51},
        {"page_size_override": 0},
        {"page_size_override": 11},
        {"page_size_override": "2"},
        {"waf_mode": None, "page_size_override": 3},
    ],
)
def test_strict_limits(invalid):
    with pytest.raises(ValidationError):
        SessionPolicyPatch.model_validate({"waf_mode": "balanced", **invalid})


async def test_expiration_is_exact_and_never_resurrects_older_decision(rt, client, admin, clock):
    path = await _path(rt, client)
    first = (await admin.post(path + "/policy", json={"waf_mode": "strict"})).json()
    change = {
        "expected_version": first["version"],
        "waf_mode": "balanced",
        "ttl_seconds": 30,
        "page_size_override": 3,
        "latency_multiplier": 0.5,
    }
    current = (await admin.post(path + "/policy", json=change)).json()
    assert current["version"] > first["version"] and not current["expired"]
    assert current["latency_multiplier"] == 0.5
    assert (await client.get("/api/v1/reports")).json()["limit"] == 3
    clock.advance(29.999)
    assert (await admin.get(path + "/policies")).json()["effective_mode"] == "balanced"
    clock.advance(0.001)
    expired = (await admin.get(path + "/policies")).json()
    assert expired["expired"] and expired["effective_mode"] == "off"
    assert expired["version"] == current["version"] and len(expired["history"]) == 2
    assert expired["latency_multiplier"] == 1 and expired["page_size_override"] is None
    assert (await client.get("/api/v1/reports")).json()["limit"] != 3


async def test_version_conflicts_are_rejected_under_concurrency(rt, client, admin):
    path = await _path(rt, client)
    results = await asyncio.gather(
        *(
            admin.post(path + "/policy", json={"expected_version": 0, "waf_mode": mode})
            for mode in ("strict", "balanced")
        )
    )
    assert sorted(r.status_code for r in results) == [200, 409]
    [decision] = (await admin.get(path + "/policies")).json()["history"]
    sid = path.rsplit("/", 1)[-1]
    stale = await rt.sessions.record_waf_decision(
        sid,
        ts=rt.clock.iso_now(),
        source="admin",
        waf_mode="off",
        previous_mode=decision["effective_mode"],
        effective_mode="off",
        expected_version=0,
    )
    assert stale is None and len(await rt.sessions.list_policy_decisions(sid, 5)) == 1


async def test_rollback_is_scoped_audited_and_preserves_deadline(rt, client, admin, clock):
    path = await _path(rt, client)
    timed = {"waf_mode": "strict", "ttl_seconds": 20, "page_size_override": 4}
    first = (await admin.post(path + "/policy", json=timed)).json()
    second = (await admin.post(path + "/policy", json={"waf_mode": None})).json()
    clock.advance(5)
    body = {"decision_id": first["version"], "expected_version": second["version"]}
    rollback = path + "/policy/rollback"
    restored = (await admin.post(rollback, json=body)).json()
    assert restored["expires_at"] == first["expires_at"] and restored["page_size_override"] == 4
    assert restored["history"][0]["rollback_from_id"] == first["version"]
    assert len(restored["history"]) == 3
    assert (await admin.post(rollback, json=body)).status_code == 409
    async with make_client(rt, ip="198.51.100.32") as other:
        other_path = await _path(rt, other)
        last = (await admin.post(other_path + "/policy", json={"waf_mode": "off"})).json()
        body["expected_version"] = last["version"]
        assert (await admin.post(other_path + "/policy/rollback", json=body)).status_code == 404
    clock.advance(15)
    body["expected_version"] = restored["version"]
    assert (await admin.post(rollback, json=body)).status_code == 409
    admin.headers.clear()
    assert (await admin.post(rollback, json=body)).status_code == 401


async def test_latency_multiplier_respects_system_and_scenario_caps(rt, monkeypatch):
    rt.settings.realistic_latency_enabled = True
    rt.settings.max_tarpit_delay_ms = 200
    rt.scenario.friction.max_delay_ms = 150
    monkeypatch.setattr(rt.gateway._rng, "lognormvariate", lambda *args: 0)
    sleep = AsyncMock()
    monkeypatch.setattr(asyncio, "sleep", sleep)
    assert await rt.gateway._latency(5, 2.5) == 150
    rt.settings.max_tarpit_delay_ms = 100
    assert await rt.gateway._latency(5, 2.5) == 100
    assert await rt.gateway._latency(0, 0.5) == rt.settings.base_latency_ms * 0.5


async def test_additive_migration_is_idempotent_and_preserves_old_history(tmp_path):
    path = tmp_path / "v15.db"
    old = sqlite3.connect(path)
    try:
        old.executescript(
            "CREATE TABLE policy_decisions (id INTEGER PRIMARY KEY, session_id TEXT, ts TEXT, "
            "source TEXT, waf_mode TEXT, previous_mode TEXT, effective_mode TEXT);"
            "INSERT INTO policy_decisions VALUES (9,'s','2026-01-01','admin','strict','off','strict');"
        )
    finally:
        old.close()
    for _ in range(2):
        db = Database(path)
        await db.connect()
        try:
            [row] = await SessionRepo(db).list_policy_decisions("s", 10)
            assert row["id"] == 9 and row["waf_mode"] == "strict"
            assert row["expires_at"] is row["rollback_from_id"] is row["page_size_override"] is None
            assert row["latency_multiplier"] == 1.0
        finally:
            await db.close()
