"""Off-path review lifecycle, conservative enforcement and admin precedence."""

from __future__ import annotations

import asyncio
import json
from contextlib import asynccontextmanager

import httpx
from conftest import make_client

from mirage.config.scenario import WafCfg
from mirage.config.settings import Settings
from mirage.core.types import EventType
from mirage.dashboard.admin_app import create_admin_app
from mirage.runtime import Runtime


@asynccontextmanager
async def running(scenario, clock, **options):
    scenario.gateway.waf = WafCfg(mode="balanced")
    cfg = Settings(
        db_path=":memory:",
        realistic_latency_enabled=False,
        admin_token="test-token",
        director_enabled=True,
        llm_enabled=False,
        _env_file=None,
        **options,
    )
    rt = Runtime(cfg, scenario, clock)
    await rt.start()
    try:
        async with (
            make_client(rt) as target,
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=create_admin_app(rt)),
                base_url="http://admin.test",
                headers={"Authorization": "Bearer test-token"},
            ) as admin,
        ):
            first = await target.get("/healthz")
            sid = first.cookies[rt.gateway.stitcher.cookie_name]
            yield rt, target, admin, sid
    finally:
        await asyncio.wait_for(rt.stop(), 5)
        assert rt.bus.subscriber_count == 0


async def _blocks(target, count=3):
    for _ in range(count):
        response = await target.get("/healthz", params={"label": "{{invoice_name}}"})
        assert response.status_code == 403


async def _reviews(rt, sid):
    await asyncio.wait_for(rt.director.drain(), 2)
    await rt.sink.flush()
    rows = await rt.events.list_for_session(sid)
    return [
        json.loads(row["payload_json"])
        for row in rows
        if row["type"] == EventType.DIRECTOR_REVIEWED
    ]


async def test_disabled_by_default_and_status_is_admin_only(rt, client):
    assert not rt.director.status()["running"]
    assert rt.bus.subscriber_count == 1
    assert (await client.get("/api/director/status")).status_code == 404
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_admin_app(rt)), base_url="http://admin.test"
    ) as admin:
        assert (await admin.get("/api/director/status")).status_code == 401


async def test_advice_only_and_cooldown(scenario, clock):
    async with running(scenario, clock) as (rt, target, admin, sid):
        await _blocks(target, 6)
        [review] = await _reviews(rt, sid)
        assert review["action"] == "advisory" and review["source"] == "rule"
        assert "invoice_name" not in json.dumps(review)
        assert not await rt.sessions.list_policy_decisions(sid, 10)
        status = (await admin.get("/api/director/status")).json()
        assert status["running"] and status["reviewed"] == 1 and status["queue_depth"] == 0
        assert status["errors"] == status["hardened"] == 0
        [recent] = status["recent"]
        assert recent["session_id"] == sid and recent["action"] == "advisory"
        assert "invoice_name" not in json.dumps(status)


async def test_auto_hardening_is_temporary_and_scoped(scenario, clock):
    async with running(scenario, clock, director_auto_harden=True) as (rt, target, admin, sid):
        path = f"/api/sessions/{sid}/policies"
        await _blocks(target, 2)
        assert not await _reviews(rt, sid)
        await _blocks(target, 1)
        [review] = await _reviews(rt, sid)
        assert review["action"] == "temporary_strict"
        snapshot = (await admin.get(path)).json()
        assert snapshot["effective_mode"] == "strict" and snapshot["history"][0]["source"] == "rule"
        async with make_client(rt, ip="198.51.100.33") as other:
            resp = await other.get("/healthz")
            second = resp.cookies[rt.gateway.stitcher.cookie_name]
            assert (await rt.gateway.policy_snapshot(second))["effective_mode"] == "balanced"
        clock.advance(rt.settings.director_ttl_seconds)
        expired = (await admin.get(path)).json()
        assert expired["expired"] and expired["effective_mode"] == "balanced"
        assert rt.director.status()["hardened"] == 1


async def test_manual_pin_and_normal_response_prevent_automatic_changes(scenario, clock):
    async with running(scenario, clock, director_auto_harden=True) as (rt, target, admin, sid):
        path = f"/api/sessions/{sid}/policy"
        assert (await admin.post(path, json={"waf_mode": "balanced"})).status_code == 200
        await _blocks(target, 2)
        assert (await target.get("/healthz")).status_code == 200
        await _blocks(target, 2)
        assert not await _reviews(rt, sid)
        await _blocks(target, 1)
        [review] = await _reviews(rt, sid)
        assert review["action"] == "unchanged"
        [pinned] = await rt.sessions.list_policy_decisions(sid, 10)
        assert pinned["source"] == "admin" and pinned["waf_mode"] == "balanced"


async def test_slow_model_does_not_block_http_or_other_reviews(scenario, clock):
    entered, release = asyncio.Event(), asyncio.Event()
    seen = []

    async def delayed(req):
        seen.append(json.loads(req.content))
        entered.set()
        await release.wait()
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": '{"priority":"high"}'}}],
                "usage": {"total_tokens": 81},
            },
        )

    async with running(scenario, clock, director_llm_enabled=True) as (rt, target, admin, sid):
        rt.llm._client = httpx.AsyncClient(transport=httpx.MockTransport(delayed))
        try:
            await _blocks(target)
            await asyncio.wait_for(entered.wait(), 1)
            assert (await asyncio.wait_for(target.get("/healthz"), 1)).status_code == 200
            async with make_client(rt, ip="198.51.100.54") as other:
                await _blocks(other)
                other_sid = other.cookies[rt.gateway.stitcher.cookie_name]
            await asyncio.wait_for(rt.director._queue.join(), 1)
            status = (await admin.get("/api/director/status")).json()
            assert status["model_calls"] == status["model_fallbacks"] == status["reviewed"] == 1
        finally:
            release.set()
        [llm] = await _reviews(rt, sid)
        [local] = await _reviews(rt, other_sid)
        assert llm["source"] == "llm" and llm["priority"] == "high"
        assert local["source"] == "rule" and local["fallback"] == "busy"
        review_status = (await admin.get("/api/director/status")).json()
        assert review_status["charged_tokens"] == 81
        assert len(review_status["recent"]) == 2
        assert review_status["recent"][0]["source"] == "llm"
        assert not await rt.sessions.list_policy_decisions(sid, 10)
        assert len(seen) == 1
        assert json.loads(seen[0]["messages"][1]["content"]) == {
            "consecutive_blocks": 3,
            "window_seconds": 60,
            "mode": "balanced",
        }


async def test_rejected_advice_cannot_change_rule_outcome_and_stop_drains(scenario, clock):
    async with running(scenario, clock, director_llm_enabled=True, director_auto_harden=True) as (
        rt,
        target,
        _admin,
        sid,
    ):

        def unexpected(req):
            return httpx.Response(
                200,
                json={
                    "choices": [{"message": {"content": '{"waf_mode":"off"}'}}],
                    "usage": {"total_tokens": 42},
                },
            )

        rt.llm._client = httpx.AsyncClient(transport=httpx.MockTransport(unexpected))
        await _blocks(target)
        [review] = await _reviews(rt, sid)
        assert review["action"] == "temporary_strict" and review["fallback"] == "invalid"
        assert (await rt.gateway.policy_snapshot(sid))["effective_mode"] == "strict"
        await rt.director.stop()
        assert rt.bus.subscriber_count == 1 and not rt.director.status()["running"]


async def test_worker_does_not_block_http_and_stale_review_loses_to_admin(scenario, clock):
    async with running(scenario, clock, director_auto_harden=True) as (rt, target, admin, sid):
        entered = asyncio.Event()
        release = asyncio.Event()
        original = rt.director._harden

        async def pause(owner, version):
            entered.set()
            await release.wait()
            return await original(owner, version)

        rt.director._harden = pause
        try:
            await _blocks(target)
            await asyncio.wait_for(entered.wait(), 1)
            assert (await asyncio.wait_for(target.get("/healthz"), 1)).status_code == 200
            change = await admin.post(f"/api/sessions/{sid}/policy", json={"waf_mode": "strict"})
            assert change.status_code == 200
        finally:
            release.set()
        [review] = await _reviews(rt, sid)
        assert review["action"] == "unchanged"
        assert rt.director.status()["errors"] == 0
