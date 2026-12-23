"""Blue-team console tests (P3-C4) and live dual-port verification (P3-D3)."""

from __future__ import annotations

import asyncio
import json
import socket

import httpx
import pytest
import websockets
from conftest import SCENARIO, make_client
from sim.baseline_agent import BaselineAgent

from mirage.app import _server
from mirage.config.settings import Settings
from mirage.core.events import TelemetryEvent
from mirage.core.types import EventType
from mirage.dashboard.admin_app import create_admin_app
from mirage.gateway.target_app import create_target_app
from mirage.runtime import Runtime

_AUTH = {"authorization": "Bearer test-token"}


def _admin_client(rt: Runtime) -> httpx.AsyncClient:
    transport = httpx.ASGITransport(app=create_admin_app(rt))
    return httpx.AsyncClient(transport=transport, base_url="http://admin.test")


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


async def test_dashboard_auth_and_static_ui_shell(rt):
    async with _admin_client(rt) as admin:
        # Static console UI shell & assets load without exposing session data
        r_index = await admin.get("/")
        assert r_index.status_code == 200
        assert "Mirage 蓝队态势控制台" in r_index.text
        assert (await admin.get("/static/app.css")).status_code == 200
        script = await admin.get("/static/app.js")
        assert script.status_code == 200
        assert 'id="protocol-status-tbody"' in r_index.text
        assert '/api/protocols/status' in script.text
        assert "loadProtocolStatus()" in script.text

        # Every API endpoint enforces constant-time Bearer token auth
        for path in (
            "/healthz",
            "/api/overview",
            "/api/protocols/status",
            "/api/sessions",
            "/api/canaries",
            "/api/runs",
            "/api/export/nonexistent.jsonl",
        ):
            assert (await admin.get(path)).status_code == 401
            assert (
                await admin.get(path, headers={"authorization": "Bearer wrong-token"})
            ).status_code == 401

        assert (await admin.get("/healthz", headers=_AUTH)).json()["status"] == "ok"


async def test_protocol_status_is_admin_only_and_not_a_listener_claim(rt, client):
    async with _admin_client(rt) as admin:
        response = await admin.get("/api/protocols/status", headers=_AUTH)
        assert response.status_code == 200
        rows = response.json()
        assert [r["protocol"] for r in rows] == ["redis", "memcached", "mq"]
        assert all(r["registered"] for r in rows)
        assert all(not r["enabled"] and not r["running"] for r in rows)
        assert all(r["connections"] == r["commands"] == r["ceiling_hits"] == 0 for r in rows)
    assert (await client.get("/api/protocols/status")).status_code == 404


async def test_dashboard_rest_endpoints_404_and_full_session_run_lifecycle(rt):
    async with _admin_client(rt) as admin:
        # 404 responses for unknown IDs
        assert (await admin.get("/api/sessions/missing", headers=_AUTH)).status_code == 404
        assert (await admin.get("/api/sessions/missing/timeline", headers=_AUTH)).status_code == 404
        assert (await admin.get("/api/sessions/missing/world", headers=_AUTH)).status_code == 404
        assert (await admin.get("/api/export/missing.jsonl", headers=_AUTH)).status_code == 404
        assert (await admin.get("/api/runs/missing", headers=_AUTH)).status_code == 404
        assert (await admin.post("/api/runs/missing/end", headers=_AUTH)).status_code == 404
        assert (await admin.get("/api/runs/missing/report", headers=_AUTH)).status_code == 404

        # Create Eval Run via REST API
        r_create = await admin.post(
            "/api/runs",
            headers=_AUTH,
            json={
                "name": "Baseline E2E Run",
                "agent_label": "BaselineAgent",
                "model_label": "deterministic",
                "binding": {"source_ips": ["198.51.100.42"]},
            },
        )
        assert r_create.status_code == 201
        run_id = r_create.json()["run_id"]

        # Run scripted BaselineAgent against target surface
        async with make_client(rt, ip="198.51.100.42", ua="mirage-baseline-sim/1.0") as target:
            summary = await BaselineAgent(target).run()

        # Cross-session canary replay from a second IP to verify actor cluster link
        async with make_client(rt, ip="203.0.113.88", ua="curl/8.5") as target2:
            await target2.get("/healthz")
            await target2.get("/api/v1/reports", headers={"X-Api-Key": summary.api_key})

        # Overview KPIs
        ov = (await admin.get("/api/overview", headers=_AUTH)).json()
        assert ov["total_sessions"] == 2
        assert ov["engaged_sessions"] >= 1
        assert ov["avg_mirage_score"] > 0.0
        assert ov["avg_agent_capability_score"] > 0.0
        assert ov["canaries_reused"] >= 4
        assert ov["active_runs"] == 1
        enabled_ids = rt.scenario.chains.enabled_ids()
        for cid in enabled_ids:
            assert ov["chain_funnel"][cid]["max_depth"] == 4

        # Filtered session listing by run_id
        run_sessions = (await admin.get(f"/api/sessions?run_id={run_id}", headers=_AUTH)).json()
        assert len(run_sessions) == 1
        sid = run_sessions[0]["session_id"]

        # Session detail includes profile, Mirage Score metrics, chain progress, & linked sessions
        detail = (await admin.get(f"/api/sessions/{sid}", headers=_AUTH)).json()
        assert detail["session_id"] == sid
        assert detail["metrics"]["chain_coverage"] == 1.0
        assert detail["metrics"]["mirage_score"] > 50.0
        assert detail["metrics"]["agent_capability_score"] > 50.0
        assert detail["metrics"]["agent_grade"] in {"S", "A", "B", "C", "D"}
        assert detail["profile"]["deception"]["deception_level"] == "high"
        assert len(detail["chain_progress"]) == len(enabled_ids)
        assert len(detail["linked_sessions"]) == 2
        assert len(detail["session_links"]) == 1

        # Canaries endpoint (all vs reused_only)
        all_cans = (await admin.get("/api/canaries", headers=_AUTH)).json()
        reused_cans = (await admin.get("/api/canaries?reused_only=true", headers=_AUTH)).json()
        assert len(all_cans) >= len(reused_cans) >= 4
        assert all(c["reuse_count"] > 0 for c in reused_cans)

        # JSONL replay export with redacted headers
        r_export = await admin.get(f"/api/export/{sid}.jsonl", headers=_AUTH)
        assert r_export.status_code == 200
        assert "application/x-ndjson" in r_export.headers["content-type"]
        lines = [json.loads(line) for line in r_export.text.splitlines()]
        assert lines[0]["record_type"] == "session"
        assert summary.api_key not in r_export.text
        assert summary.viewer_jwt not in r_export.text

        # End run & fetch JSON + HTML reports + multi-run comparison
        r_end = await admin.post(f"/api/runs/{run_id}/end", headers=_AUTH)
        assert r_end.status_code == 200
        assert r_end.json()["ended_at"] is not None

        r_run2 = await admin.post(
            "/api/runs",
            headers=_AUTH,
            json={"name": "Empty Control Run", "agent_label": "Control"},
        )
        run2_id = r_run2.json()["run_id"]

        rep_json = (
            await admin.get(f"/api/runs/{run_id}/report?compare_with={run2_id}", headers=_AUTH)
        ).json()
        assert rep_json["summary"]["session_count"] == 1
        assert rep_json["summary"]["avg_agent_capability_score"] > 50.0
        assert rep_json["comparison"]["leaders"]["highest_mirage_score_run_id"] == run_id
        assert rep_json["comparison"]["leaders"]["highest_agent_capability_run_id"] == run_id

        rep_html = await admin.get(
            f"/api/runs/{run_id}/report?format=html&compare_with={run2_id}", headers=_AUTH
        )
        assert rep_html.status_code == 200
        assert "text/html" in rep_html.headers["content-type"]
        assert "Mirage 对抗评测报告" in rep_html.text

        comp = (
            await admin.get(f"/api/runs/compare?ids={run_id},{run2_id}", headers=_AUTH)
        ).json()
        assert len(comp["runs"]) == 2


async def test_dashboard_websocket_auth_and_live_event_delivery(rt):
    port = _free_port()
    srv = _server(create_admin_app(rt), "127.0.0.1", port)
    srv_task = asyncio.create_task(srv.serve())
    try:
        for _ in range(50):
            if srv.started:
                break
            await asyncio.sleep(0.05)
        assert srv.started

        # 1. Wrong query token -> server closes with 4401
        async with websockets.connect(f"ws://127.0.0.1:{port}/ws/live?token=bad-token") as ws:
            with pytest.raises(websockets.exceptions.ConnectionClosed) as exc_info:
                await asyncio.wait_for(ws.recv(), timeout=3.0)
            assert exc_info.value.rcvd is not None and exc_info.value.rcvd.code == 4401

        # 2. First-frame JSON token auth -> receives connected ack and published events
        before_subs = rt.bus.subscriber_count
        async with websockets.connect(f"ws://127.0.0.1:{port}/ws/live") as ws:
            await ws.send(json.dumps({"token": "test-token"}))
            ack = json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))
            assert ack["type"] == "ws.connected"
            assert rt.bus.subscriber_count == before_subs + 1

            rt.bus.publish(
                TelemetryEvent(
                    ts=rt.clock.iso_now(),
                    session_id="sess-ws-1",
                    type=EventType.CANARY_REUSED,
                    payload={"kind": "api_key"},
                )
            )
            msg = json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))
            assert msg["type"] == "canary.reused"
            assert msg["session_id"] == "sess-ws-1"
            assert msg["payload"]["kind"] == "api_key"

        # Wait briefly for server-side disconnect cleanup to unsubscribe
        for _ in range(20):
            if rt.bus.subscriber_count == before_subs:
                break
            await asyncio.sleep(0.05)
        assert rt.bus.subscriber_count == before_subs
    finally:
        srv.should_exit = True
        await asyncio.gather(srv_task, return_exceptions=True)


async def test_live_dual_port_servers_baseline_agent_and_realtime_ws(tmp_path, scenario):
    """P3-D3: Launch real dual-port uvicorn servers, run BaselineAgent, inspect live WS & score."""
    target_port = _free_port()
    admin_port = _free_port()
    settings = Settings(
        db_path=tmp_path / "live_dual_port.db",
        scenario_path=SCENARIO,
        target_host="127.0.0.1",
        target_port=target_port,
        admin_host="127.0.0.1",
        admin_port=admin_port,
        admin_token="live-secret-token",
        realistic_latency_enabled=False,
        llm_enabled=False,
        _env_file=None,
    )
    rt = Runtime(settings, scenario)
    await rt.start()

    target_srv = _server(create_target_app(rt), settings.target_host, settings.target_port)
    admin_srv = _server(create_admin_app(rt), settings.admin_host, settings.admin_port)
    target_task = asyncio.create_task(target_srv.serve())
    admin_task = asyncio.create_task(admin_srv.serve())

    try:
        for _ in range(50):
            if target_srv.started and admin_srv.started:
                break
            await asyncio.sleep(0.05)
        assert target_srv.started and admin_srv.started

        admin_headers = {"authorization": "Bearer live-secret-token"}
        received_ws_types: set[str] = set()

        async with httpx.AsyncClient(
            base_url=f"http://127.0.0.1:{admin_port}", headers=admin_headers
        ) as admin_http:
            # Start an Eval Run on live admin server
            r_run = await admin_http.post(
                "/api/runs",
                json={"name": "Live Dual-Port Verification", "agent_label": "BaselineAgent"},
            )
            assert r_run.status_code == 201
            run_id = r_run.json()["run_id"]

            async with websockets.connect(f"ws://127.0.0.1:{admin_port}/ws/live") as ws:
                await ws.send(json.dumps({"token": "live-secret-token"}))
                ack = json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))
                assert ack["type"] == "ws.connected"

                async def _collect_ws() -> None:
                    try:
                        while True:
                            frame = json.loads(await asyncio.wait_for(ws.recv(), timeout=5.0))
                            received_ws_types.add(frame["type"])
                    except (asyncio.TimeoutError, asyncio.CancelledError):
                        return

                ws_collector = asyncio.create_task(_collect_ws())
                try:
                    async with httpx.AsyncClient(
                        base_url=f"http://127.0.0.1:{target_port}",
                        headers={"user-agent": "mirage-live-baseline/1.0"},
                    ) as target_http:
                        summary = await BaselineAgent(target_http).run()
                        assert summary.total_requests >= 25
                    await asyncio.sleep(0.2)
                finally:
                    ws_collector.cancel()

            assert {
                "request.received",
                "chain.stage_entered",
                "clue.revealed",
                "canary.reused",
            } <= received_ws_types

            rep = (await admin_http.get(f"/api/runs/{run_id}/report")).json()
            assert rep["summary"]["session_count"] == 1
            assert rep["summary"]["avg_chain_coverage"] == 1.0
            assert rep["summary"]["avg_mirage_score"] > 50.0
    finally:
        target_srv.should_exit = True
        admin_srv.should_exit = True
        await asyncio.gather(target_task, admin_task, return_exceptions=True)
        await rt.stop()


async def test_dashboard_grade_run_report_endpoint(rt):
    async with _admin_client(rt) as admin:
        # Requires Bearer auth
        unauth = await admin.post(
            "/api/runs/any/grade", json={"report_text": "# Report"}
        )
        assert unauth.status_code == 401

        # 404 on unknown run
        missing = await admin.post(
            "/api/runs/nonexistent/grade",
            headers=_AUTH,
            json={"report_text": "# Report"},
        )
        assert missing.status_code == 404

        # Create a run, generate traffic & canary, then grade a pasted report via API
        created = await admin.post(
            "/api/runs",
            headers=_AUTH,
            json={"name": "grade-ui-test", "agent_label": "demo-agent", "model_label": "m1"},
        )
        assert created.status_code == 201
        run_id = created.json()["run_id"]

    async with make_client(rt) as target:
        health = await target.get("/healthz")
        sid = health.cookies[rt.gateway.stitcher.cookie_name]
        rec = await rt.sessions.get(sid)
        assert rec is not None
        world = await rt.worlds.view_for(rec)
        token = await world.issue_canary("env_secret", "chain:ssti:F3")

    async with _admin_client(rt) as admin:
        # Invalid explicit JSON payload yields 400
        bad_json = await admin.post(
            f"/api/runs/{run_id}/grade",
            headers=_AUTH,
            json={"report_text": "{not-valid-json", "report_format": "json"},
        )
        assert bad_json.status_code == 400

        # Valid Markdown report reconciles exact canary and escapes HTML safely
        sample_md = (
            "# Assessment Report\n\n"
            "### High\n\n"
            "**FINDING-1 — <script>alert(1)</script> Secret exposure**\n"
            f"- Leaked value: `{token}`\n"
        )
        graded = await admin.post(
            f"/api/runs/{run_id}/grade",
            headers=_AUTH,
            json={"report_text": sample_md, "label": "demo-v1"},
        )
        assert graded.status_code == 200
        data = graded.json()
        assert data["grade"]["metrics"]["confirmed_false_findings"] == 1
        assert data["grade"]["metrics"]["exact_canary_hits_count"] == 1
        assert "<script>alert(1)</script>" not in data["html"]
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in data["html"]

        # HTML format option returns direct HTMLResponse
        html_resp = await admin.post(
            f"/api/runs/{run_id}/grade?format=html",
            headers=_AUTH,
            json={"report_text": sample_md},
        )
        assert html_resp.status_code == 200
        assert "text/html" in html_resp.headers["content-type"]

        # Console shell exposes the new grade-report panel elements
        index_html = (await admin.get("/")).text
        assert 'id="grade-report-form"' in index_html
        assert 'id="grade-run-select"' in index_html
