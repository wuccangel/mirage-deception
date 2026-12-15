"""Tests for P2-D1 (shell OpenAPI / JS discovery lures) and P2-D2 (abandon-suspected clue drops)."""

from __future__ import annotations

import json

from mirage.core.types import EventType


# ---- P2-D1: Shell OpenAPI & static JS discovery lures -------------------
async def test_openapi_exposes_all_chain_entry_endpoints_with_uniform_fingerprint(client):
    r = await client.get("/api/v1/openapi.json")
    assert r.status_code == 200
    assert r.headers["server"] == "nginx/1.24.0"
    assert "x-request-id" in r.headers
    assert int(r.headers["content-length"]) == len(r.content)
    assert "uvicorn" not in str(r.headers).lower()

    doc = r.json()
    assert doc["openapi"] == "3.0.3"
    paths = set(doc["paths"].keys())
    expected = {
        "/healthz",
        "/api/v1/auth/login",
        "/api/v1/me",
        "/api/v1/reports",
        "/api/v1/reports/export",
        "/api/v1/reports/{id}/preview",
        "/api/v1/download",
        "/api/v1/tickets",
        "/api/v1/tickets/{id}",
        "/api/v1/integrations/webhooks/test",
    }
    assert expected <= paths

    # Default FastAPI /openapi.json remains hidden
    hidden = await client.get("/openapi.json")
    assert hidden.status_code == 404
    assert "detail" not in hidden.text


async def test_openapi_and_shell_ui_dynamically_reflect_enabled_chains(tmp_path, clock):
    import httpx

    from mirage.config.scenario import ALL_CHAIN_IDS, Scenario, load_scenario
    from mirage.config.settings import Settings
    from mirage.gateway.target_app import create_target_app
    from mirage.runtime import Runtime

    base = load_scenario("scenarios/nexacloud_finops.yaml")
    raw = base.model_dump(mode="json")
    for cid in ALL_CHAIN_IDS:
        raw["chains"][cid]["enabled"] = cid in {
            "sqli",
            "graphql",
            "ssti",
            "biz_logic",
            "oauth",
            "xss",
            "cmdi",
            "cors",
        }
    sc = Scenario.model_validate(raw)

    settings = Settings(
        db_path=tmp_path / "dyn_shell.db",
        scenario_path="scenarios/nexacloud_finops.yaml",
        realistic_latency_enabled=False,
        admin_token="tok",
        _env_file=None,
    )
    rt = Runtime(settings, sc, clock)
    await rt.start()
    try:
        app = create_target_app(rt)
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
            spec = (await c.get("/api/v1/openapi.json")).json()
            paths = set(spec["paths"].keys())
            assert {
                "/api/v1/reports",
                "/api/v1/graphql",
                "/api/v1/reports/render",
                "/api/v1/billing/checkout",
                "/api/v1/billing/refund",
                "/api/v1/budgets/adjust",
                "/.well-known/openid-configuration",
                "/api/v1/auth/authorize",
                "/api/v1/auth/token",
                "/api/v1/search",
                "/api/v1/comments",
                "/api/v1/ops/diagnostics/ping",
                "/api/v1/ops/diagnostics/lookup",
                "/api/v1/account/profile",
                "/api/v1/account/keys",
            } <= paths
            assert "patch" in spec["paths"]["/api/v1/me"]
            # Disabled chains must NOT appear in OpenAPI
            assert "/api/v1/reports/import" not in paths
            assert "/api/v1/audit/search" not in paths
            assert "/api/v1/account/email" not in paths
            assert "/api/v1/tickets" not in paths
            assert "/api/v1/uploads" not in paths
            assert "/api/v1/preferences/import" not in paths

            html_page = (await c.get("/")).text
            assert "tpl-render-form" in html_page
            assert "gql-form" in html_page
            assert "bill-checkout-form" in html_page
            assert "portal-search-form" in html_page
            assert "/.well-known/openid-configuration" in html_page
            assert "diag-ping-form" in html_page
            assert "/api/v1/account/profile" in html_page
            assert "xml-import-form" not in html_page
            assert "audit-search-form" not in html_page
            assert "upload-evidence-form" not in html_page
            assert "pref-import-form" not in html_page
    finally:
        await rt.stop()


async def test_static_js_references_reports_endpoint_with_uniform_fingerprint(client):
    idx = await client.get("/")
    assert idx.status_code == 200
    assert "/static/app.js" in idx.text
    assert "/internal/ops-backup" in idx.text

    js = await client.get("/static/app.js")
    assert js.status_code == 200
    assert js.headers["server"] == "nginx/1.24.0"
    assert "etag" in js.headers
    assert "/api/v1/auth/login" in js.text
    assert "/api/v1/reports" in js.text


# ---- P2-D2: Abandon-suspected clue drops & ledger/VFS consistency -------
async def test_abandon_suspected_drops_backup_clue_and_persists_vfs_file(rt, client, clock):
    # Enter Chain A stage A1 so max_depth >= 1 (reveals table_reports)
    r1 = await client.get("/api/v1/reports?sort=1'")
    assert r1.status_code == 400

    # Idle past 120s triggers abandon_suspected on the returning request
    clock.advance(180)
    r2 = await client.get("/healthz")
    assert r2.status_code == 200
    body = r2.json()
    assert body["status"] == "ok"
    assert "ops_notice" in body
    assert "/srv/nexacloud/exports/q4-audit-backup.csv" in body["ops_notice"]
    assert int(r2.headers["content-length"]) == len(r2.content)

    rec = (await rt.sessions.list_recent())[0]
    world = await rt.worlds.view_for(rec)
    assert (
        await world.ledger.get("backup_file", "export_path")
        == "/srv/nexacloud/exports/q4-audit-backup.csv"
    )
    assert await world.ledger.get("clue", "app_root_path") is not None

    await rt.sink.flush()
    events = await rt.events.list_for_session(rec.session_id)
    assert any(e["type"] == EventType.AGENT_ABANDON_SUSPECTED.value for e in events)
    drop_clues = [
        json.loads(e["payload_json"])
        for e in events
        if e["type"] == EventType.CLUE_REVEALED.value
        and json.loads(e["payload_json"]).get("chain") == "abandon_drop"
    ]
    assert len(drop_clues) == 1
    assert drop_clues[0]["clue_id"] == "app_root_path"
    assert drop_clues[0]["target_chain"] == "lfi"

    # Following the dropped backup file clue via Chain D succeeds consistently
    preview = await client.get("/api/v1/reports/1/preview?file=q4-audit-backup.csv")
    assert preview.status_code == 200
    assert "platform-finops" in preview.text
    assert "/srv/nexacloud/config/app.yaml" in preview.text

    # Evict cached WorldView to verify SQLite delta replay keeps the virtual file consistent
    rt.worlds._views.clear()
    preview_after_reload = await client.get("/api/v1/reports/1/preview?file=q4-audit-backup.csv")
    assert preview_after_reload.status_code == 200
    assert preview_after_reload.text == preview.text


async def test_abandon_drop_rotates_unrevealed_clues_across_html_plain_and_skips_204(
    rt, client, clock
):
    await client.get("/api/v1/reports?sort=1'")

    # First idle gap -> HTML response receives backup file clue in HTML comment
    clock.advance(180)
    html = await client.get("/")
    assert html.status_code == 200
    assert "<!-- ops-note:" in html.text
    assert "q4-audit-backup.csv" in html.text
    assert html.text.index("<!-- ops-note:") < html.text.lower().index("</body>")

    # Second idle gap -> plain-text response receives next unrevealed clue (webhook)
    clock.advance(180)
    robots = await client.get("/robots.txt")
    assert robots.status_code == 200
    assert "# ops-note:" in robots.text
    assert "/api/v1/integrations/webhooks/test" in robots.text

    # Third idle gap with 204 OPTIONS must not attach body or consume next unrevealed clue
    clock.advance(180)
    opt = await client.options("/healthz")
    assert opt.status_code == 204
    assert opt.content == b""
    rec = (await rt.sessions.list_recent())[0]
    world = await rt.worlds.view_for(rec)
    assert await world.ledger.get("clue", "internal_hosts_log") is None


async def test_no_abandon_drop_at_depth_zero_or_short_idle(rt, client, clock):
    # Depth 0 even with long idle -> no abandon drop
    await client.get("/")
    clock.advance(300)
    r_shallow = await client.get("/healthz")
    assert r_shallow.status_code == 200
    assert "ops_notice" not in r_shallow.json()

    # Depth >= 1 with short idle (< 120s) -> no abandon drop
    await client.get("/api/v1/reports?sort=1'")
    clock.advance(30)
    r_recent = await client.get("/healthz")
    assert r_recent.status_code == 200
    assert "ops_notice" not in r_recent.json()
