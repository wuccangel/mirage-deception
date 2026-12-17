"""Cross-surface telemetry attribution only, scoped to active evaluation runs."""

import asyncio

from conftest import make_client


async def test_unique_address_reuses_actor_without_extra_http_request(rt, client, clock):
    await client.get("/healthz")
    [http] = await rt.sessions.list_recent()
    clock.advance(2)
    result = await rt.gateway.stitcher.resolve_protocol(http.first_ip)
    assert result.via == "ip" and not result.is_new
    assert result.session.actor_id == http.actor_id
    assert await rt.worlds.view_for(result.session) is await rt.worlds.view_for(http)
    current = await rt.sessions.get(http.session_id)
    assert current.request_count == 1 and current.last_seen == clock.iso_now()
    other = await rt.gateway.stitcher.resolve_protocol("203.0.113.6")
    assert other.is_new and other.session.actor_id != http.actor_id


async def test_shared_ip_is_ambiguous_unless_a_known_marker_identifies_the_actor(rt, client):
    await client.get("/healthz")
    [first] = await rt.sessions.list_recent()
    world = await rt.worlds.view_for(first)
    marker = await world.issue_canary("jwt_kid", "test")
    async with make_client(rt, ua="DifferentBrowser/1") as second:
        await second.get("/healthz")
    assert len(await rt.sessions.list_recent()) == 2
    resolve = rt.gateway.stitcher.resolve_protocol
    ambiguous = await resolve(first.first_ip)
    assert ambiguous.is_new and ambiguous.session.request_count == 0
    assert (await resolve(first.first_ip)).session.session_id == ambiguous.session.session_id
    match = await resolve(first.first_ip, marker)
    assert match.via == "canary" and match.session.session_id == first.session_id


async def test_attribution_cannot_cross_runs_or_idle_cutoff(rt, client, clock):
    await client.get("/healthz")
    [http] = await rt.sessions.list_recent()
    marker = await (await rt.worlds.view_for(http)).issue_canary("jwt_kid", "test")
    run = await rt.eval_runs.create(name="new", started_at=clock.iso_now())
    resolve = rt.gateway.stitcher.resolve_protocol
    current = await resolve(http.first_ip, marker)
    assert current.is_new and current.session.run_id == run.run_id
    assert current.session.actor_id != http.actor_id
    assert (await resolve(http.first_ip)).session.session_id == current.session.session_id
    clock.advance(rt.scenario.gateway.session_idle_dormant_seconds + 1)
    fresh = await resolve(http.first_ip)
    assert fresh.is_new and fresh.session.session_id != current.session.session_id


async def test_concurrent_first_connections_share_one_record(rt):
    resolve = rt.gateway.stitcher.resolve_protocol
    results = await asyncio.gather(*(resolve("2001:db8::5") for _ in range(6)))
    assert sum(item.is_new for item in results) == 1
    assert len({item.session.session_id for item in results}) == 1
    assert (await resolve("2001:0db8:0::5")).session.session_id == results[0].session.session_id
