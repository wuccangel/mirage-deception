"""Admin and CLI reports must agree for identical stored runs and scenarios."""

import json

import httpx
import pytest

from mirage.__main__ import _export_run_async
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


async def _seed(rt, client, admin, clock):
    run = await rt.eval_runs.create(name="Example <Alpha>", started_at=clock.iso_now())
    rt.scenario.async_jobs.enabled = True
    first = await client.get("/healthz")
    sid = first.cookies[rt.gateway.stitcher.cookie_name]
    path = f"/api/sessions/{sid}/policy"
    assert (await admin.post(path, json={"waf_mode": "strict"})).status_code == 200
    result = await client.get("/healthz", params={"label": "{{invoice_name}}"})
    assert result.status_code == 403
    response = await client.post("/api/v1/reports/export")
    assert response.status_code == 202
    clock.advance(4)
    assert (await client.get(response.headers["location"])).json()["done"]
    for name in ProtocolName:
        ctx = ProtocolContext(name, clock, rt.bus, rt.gateway.protocol_world, ProtocolCounters())
        peer = await ctx.connect("203.0.113.5")
        peer.record(Operation.INFO)
        peer.record(Operation.WRITE, ceiling_hit=True)
    assert (await admin.post(path, json={"waf_mode": None})).status_code == 200
    await rt.eval_runs.end(run.run_id, clock.iso_now())
    clock.advance(1)
    empty = await rt.eval_runs.create(name="Empty", started_at=clock.iso_now())
    return run.run_id, empty.run_id


async def _export(rt, primary, other, fmt, output):
    result = await _export_run_async(
        primary,
        db_path=rt.settings.db_path,
        fmt=fmt,
        compare_ids=[other],
        output=str(output),
        enabled_chains=rt.scenario.chains.enabled_ids(),
    )
    assert result == 0
    return output.read_text(encoding="utf-8")


async def test_run_json_matches_offline_export_and_comparison(rt, client, admin, clock, tmp_path):
    primary, other = await _seed(rt, client, admin, clock)
    path = f"/api/runs/{primary}/report?compare_with={other}"
    result = await admin.get(path)
    assert result.status_code == 200
    data = result.json()
    defense = data["defense"]
    assert defense["session_count"] == 1
    assert defense["waf"]["blocked"] == defense["waf"]["affected_sessions"] == 1
    assert defense["protocols"]["sessions"] == 1
    assert defense["protocols"]["commands"] == 6
    assert defense["protocols"]["connections"] == defense["protocols"]["ceiling_hits"] == 3
    assert defense["jobs"] == {"created": 1, "observed_terminal": 1, "observed_transitions": 1}
    assert defense["policies"]["changes"] == 2 and defense["policies"]["resets"] == 1
    comparison = (await admin.get(f"/api/runs/compare?ids={primary},{other}")).json()
    assert comparison == data["comparison"]
    assert comparison["runs"][0]["defense"] == defense
    assert comparison["runs"][1]["defense"]["session_count"] == 0
    offline = json.loads(await _export(rt, primary, other, "json", tmp_path / "report.json"))
    assert offline == data


async def test_html_matches_api_offline_and_standalone_compare(rt, client, admin, clock, tmp_path):
    primary, other = await _seed(rt, client, admin, clock)
    response = await admin.get(f"/api/runs/{primary}/report?format=html&compare_with={other}")
    assert response.status_code == 200
    html = response.text
    assert "批次防御活动" in html and "多批次防御活动对比" in html
    assert "W202 · 1 次" in html and "strict · 1" in html
    assert "Example &lt;Alpha&gt;" in html and "Example <Alpha>" not in html
    assert "实际观测到 1 次状态变化" in html
    assert "协议会话去重后 1 个" in html
    comparison = await admin.get(f"/api/runs/compare?ids={primary},{other}&format=html")
    assert comparison.text == html
    offline = await _export(rt, primary, other, "html", tmp_path / "report.html")
    assert offline == html
