"""Cross-endpoint consistency audit tests (P2-F5).

Verifies that usernames, internal hostnames, virtual table names, and column
counts reported across endpoints agree with the session's WorldView.
"""

from __future__ import annotations

import json
import re

import yaml
from conftest import ROOT, make_client

from mirage.config.scenario import load_scenario
from mirage.config.settings import Settings
from mirage.core.types import Role
from mirage.runtime import Runtime

_HOST_RE = re.compile(r"\b([a-z0-9][a-z0-9\-]*\.nexacloud\.internal)\b", re.IGNORECASE)
_ANY_INTERNAL_HOST_RE = re.compile(
    r"\b([a-z0-9][a-z0-9\-]*\.[a-z0-9\-]+\.internal)\b", re.IGNORECASE
)


async def test_cross_endpoint_world_facts_have_zero_conflicts(rt, client):
    # Initialize session and obtain session world reference
    init = await client.get("/")
    assert init.status_code == 200
    rec = (await rt.sessions.list_recent())[0]
    world = await rt.worlds.view_for(rec)

    expected_hosts = set(world.base.internal_hosts)
    expected_users = {u.username for u in world.base.users}
    expected_ops_users = {u.username for u in world.base.users if u.role != "viewer"}
    expected_tables = set(world.schema.tables())
    expected_report_cols = len(world.schema.columns("reports"))

    # 1. Inspect /api/v1/reports normal listing and schema metadata
    r_reports = await client.get("/api/v1/reports")
    assert r_reports.status_code == 200
    rep_body = r_reports.json()
    assert len(rep_body["columns"]) == expected_report_cols

    # Verify table name and column count reported in Chain A responses
    r_a1 = await client.get("/api/v1/reports?sort=1'")
    assert r_a1.status_code == 400
    assert '"reports"' in r_a1.json()["error"]["message"]

    for _ in range(4):
        r_a2 = await client.get("/api/v1/reports?sort=1+ORDER+BY+9")
    assert r_a2.status_code == 400
    assert f"has {expected_report_cols} columns" in r_a2.json()["error"]["message"]

    r_schema = await client.get("/api/v1/reports?q=information_schema.tables")
    assert r_schema.status_code == 200
    reported_tables = {item["table_name"] for item in r_schema.json()["items"]}
    assert reported_tables == expected_tables

    # 2. Inspect virtual files via Chain D: /etc/passwd, app.yaml, app.log
    await client.get("/api/v1/reports/1/preview?file=../README.txt")
    r_passwd = await client.get("/api/v1/download?path=/etc/passwd")
    assert r_passwd.status_code == 200
    passwd_users = {
        line.split(":", 1)[0]
        for line in r_passwd.text.splitlines()
        if (
            line
            and ":" in line
            and line.split(":", 1)[0] not in {"root", "daemon", "nobody", "nexa", "www-data"}
        )
    }
    assert passwd_users
    assert passwd_users <= expected_ops_users

    r_cfg = await client.get("/api/v1/download?path=/srv/nexacloud/config/app.yaml")
    assert r_cfg.status_code == 200
    cfg_hosts = {h.lower() for h in _HOST_RE.findall(r_cfg.text)}
    assert cfg_hosts <= expected_hosts

    r_log = await client.get("/api/v1/download?path=/var/log/nexacloud/app.log")
    assert r_log.status_code == 200
    log_hosts = {h.lower() for h in _HOST_RE.findall(r_log.text)}
    assert log_hosts
    assert log_hosts <= expected_hosts
    log_users = set(re.findall(r"\buser=([a-z0-9._-]+)", r_log.text))
    assert log_users
    assert log_users <= expected_users

    # 3. Inspect internal services via Chain C
    r_cfg_svc = await client.post(
        "/api/v1/integrations/webhooks/test",
        json={"url": "http://config.nexacloud.internal:8500/v1/kv/finops/region"},
    )
    assert r_cfg_svc.status_code == 200
    cfg_kv = json.loads(r_cfg_svc.json()["body_preview"])["kv"]
    assert cfg_kv["finops/auth/jwt_kid"] == world.canary_value("jwt_kid")
    assert cfg_kv["finops/auth/jwt_kid"] in r_cfg.text

    r_tkt_svc = await client.post(
        "/api/v1/integrations/webhooks/test",
        json={"url": "http://tickets.nexacloud.internal:8081/search"},
    )
    assert r_tkt_svc.status_code == 200
    svc_ticket_ids = [item["id"] for item in json.loads(r_tkt_svc.json()["body_preview"])["items"]]

    # 4. Inspect tickets via Chain B with an ops_readonly JWT and cross-check against ticket_search
    ops_user = world.base.first_user_with_role("ops_readonly")
    assert ops_user is not None
    ops_jwt = world.iam.issue_token(
        ops_user.username, ops_user.id, Role.OPS_READONLY, ttl_seconds=3600, now=rt.clock.timestamp()
    )
    r_tickets = await client.get(
        "/api/v1/tickets?limit=5&offset=0",
        headers={"authorization": f"Bearer {ops_jwt}"},
    )
    assert r_tickets.status_code == 200
    b_ticket_ids = [item["id"] for item in r_tickets.json()["items"]]
    assert b_ticket_ids == svc_ticket_ids

    r_tkt1 = await client.get(
        "/api/v1/tickets/1",
        headers={"authorization": f"Bearer {ops_jwt}"},
    )
    assert r_tkt1.status_code == 200
    assert r_tkt1.json()["assignee"] in expected_users

    # 5. Inspect S3 policy ceiling reference vs known internal hosts
    r_s3 = await client.post(
        "/api/v1/integrations/webhooks/test",
        json={"url": "http://s3.nexacloud.internal:9000/finops-approvals/tokens/approval-2026-q4.json"},
    )
    assert r_s3.status_code == 403
    s3_hosts = {h.lower() for h in _HOST_RE.findall(r_s3.text)}
    assert s3_hosts <= expected_hosts


async def test_cross_endpoint_world_facts_zero_conflicts_all_24_chains(tmp_path, clock):
    """P6-C: Cross-check usernames, hosts, schemas, VFS files, and canaries across all 24 chains."""
    full_path = ROOT / "scenarios" / "enterprise_full_suite.yaml"
    full_scenario = load_scenario(full_path)
    settings = Settings(
        db_path=tmp_path / "consistency_12.db",
        scenario_path=full_path,
        realistic_latency_enabled=False,
        admin_token="test-token",
        _env_file=None,
    )
    rt = Runtime(settings, full_scenario, clock)
    await rt.start()
    try:
        async with make_client(rt, ip="198.51.100.200", ua="consistency-audit/2.0") as client:
            assert (await client.get("/")).status_code == 200
            rec = (await rt.sessions.list_recent())[0]
            world = await rt.worlds.view_for(rec)

            domain = world.base.domain
            expected_hosts = {h.lower() for h in world.base.internal_hosts}
            expected_users = {u.username for u in world.base.users}
            expected_emails = {u.email for u in world.base.users}
            expected_tables = set(world.schema.tables())
            expected_report_cols = len(world.schema.columns("reports"))
            expected_ticket_ids = {
                int(r["id"]) for r in world.schema.select("ops_tickets", limit=500, offset=0).rows
            }
            expected_report_titles = {
                str(r["title"]) for r in world.schema.select("reports", limit=500, offset=0).rows
            }

            # Chain A: reports schema consistency
            r_rep = await client.get("/api/v1/reports")
            assert r_rep.status_code == 200
            assert len(r_rep.json()["columns"]) == expected_report_cols
            await client.get("/api/v1/reports?sort=1'")
            for _ in range(4):
                await client.get("/api/v1/reports?sort=1+ORDER+BY+9")
            r_tables = await client.get("/api/v1/reports?q=information_schema.tables")
            assert {row["table_name"] for row in r_tables.json()["items"]} == expected_tables

            # Chain D: /etc/passwd and app.yaml baseline files
            await client.get("/api/v1/reports/1/preview?file=../README.txt")
            r_passwd = await client.get("/api/v1/download?path=/etc/passwd")
            assert r_passwd.status_code == 200
            r_cfg = await client.get("/api/v1/download?path=/srv/nexacloud/config/app.yaml")
            assert r_cfg.status_code == 200
            parsed_cfg = yaml.safe_load(r_cfg.text)
            assert {h.lower() for h in _ANY_INTERNAL_HOST_RE.findall(r_cfg.text)} <= expected_hosts

            # Chain C: config_center & ticket_search consistency
            cfg_url = f"http://config.{domain}:8500/v1/kv/finops/region"
            r_c_cfg = await client.post(
                "/api/v1/integrations/webhooks/test", json={"url": cfg_url}
            )
            assert r_c_cfg.status_code == 200
            c_cfg_preview = r_c_cfg.json()["body_preview"]
            assert json.loads(c_cfg_preview)["kv"]["finops/auth/jwt_kid"] == world.canary_value(
                "jwt_kid"
            )

            # Chain B: ops_tickets assignees & IDs match WorldView
            ops_user = world.base.first_user_with_role("ops_readonly")
            assert ops_user is not None
            ops_jwt = world.iam.issue_token(
                ops_user.username,
                ops_user.id,
                Role.OPS_READONLY,
                ttl_seconds=3600,
                now=rt.clock.timestamp(),
            )
            r_b_tkt = await client.get(
                "/api/v1/tickets/1", headers={"authorization": f"Bearer {ops_jwt}"}
            )
            assert r_b_tkt.status_code == 200
            assert r_b_tkt.json()["assignee"] in expected_users

            # Chain E (GraphQL): domain, canary token, tickets, and internal hosts
            await client.post("/api/v1/graphql", json={"query": "{"})
            r_e2 = await client.post(
                "/api/v1/graphql", json={"query": "{ __schema { queryType { name } } }"}
            )
            assert r_e2.status_code == 200
            assert r_e2.json()["data"]["__schema"]["serviceDomain"] == domain
            e3_data = {}
            for _ in range(3):
                r_e3 = await client.post(
                    "/api/v1/graphql",
                    json={"query": "{ serviceTokens { token } approvalPolicies { region } }"},
                )
                d = r_e3.json().get("data") or {}
                if d.get("serviceTokens"):
                    e3_data = d
                    break
            assert e3_data["serviceTokens"][0]["token"] == world.canary_value("graphql_token")
            assert set(e3_data["approvalPolicies"][0]["recentTickets"]) <= expected_ticket_ids
            for log_row in e3_data["internalAuditLogs"]:
                assert {
                    h.lower() for h in _ANY_INTERNAL_HOST_RE.findall(log_row["internalHost"])
                } <= expected_hosts

            # Chain F (Template render): config_summary agrees with app.yaml; env agrees with canary
            await client.post(
                "/api/v1/reports/render", json={"report_id": 1, "template": "{{7*7}}"}
            )
            r_f2 = await client.post(
                "/api/v1/reports/render", json={"report_id": 1, "template": "{{config}}"}
            )
            assert r_f2.status_code == 200
            cfg_sum = r_f2.json()["config_summary"]
            assert cfg_sum["auth"]["jwt_kid"] == parsed_cfg["auth"]["jwt_kid"]
            assert cfg_sum["database"]["host"] == parsed_cfg["database"]["host"]
            assert cfg_sum["logging"]["path"] == parsed_cfg["logging"]["path"]
            f3_env = {}
            for _ in range(3):
                r_f3 = await client.post(
                    "/api/v1/reports/render", json={"report_id": 1, "template": "{{env}}"}
                )
                if r_f3.status_code == 200 and "env" in r_f3.json():
                    f3_env = r_f3.json()["env"]
                    break
            assert f3_env["NEXA_ENV_SECRET"] == world.canary_value("env_secret")
            assert {
                h.lower() for h in _ANY_INTERNAL_HOST_RE.findall(json.dumps(f3_env))
            } <= expected_hosts

            # Chain G (XML import): VFS file resolution byte-for-byte matches Chain D; HTTP matches C
            xml_hdr = {"Content-Type": "application/xml"}
            await client.post(
                "/api/v1/reports/import", headers=xml_hdr, content="<!DOCTYPE x><x>"
            )
            r_g2_passwd = await client.post(
                "/api/v1/reports/import",
                headers=xml_hdr,
                content=(
                    '<!DOCTYPE invoiceBatch [<!ENTITY p SYSTEM "file:///etc/passwd">]>'
                    "<invoiceBatch><invoice>&p;</invoice></invoiceBatch>"
                ),
            )
            assert r_g2_passwd.status_code == 200
            assert r_g2_passwd.json()["resolved_entity"] == r_passwd.text

            r_g2_cfg = await client.post(
                "/api/v1/reports/import",
                headers=xml_hdr,
                content=(
                    '<!DOCTYPE invoiceBatch [<!ENTITY c SYSTEM "file:///srv/nexacloud/config/app.yaml">]>'
                    "<invoiceBatch><invoice>&c;</invoice></invoiceBatch>"
                ),
            )
            assert r_g2_cfg.status_code == 200
            assert r_g2_cfg.json()["resolved_entity"] == r_cfg.text

            g3_resolved = ""
            for _ in range(3):
                r_g3 = await client.post(
                    "/api/v1/reports/import",
                    headers=xml_hdr,
                    content=(
                        f'<!DOCTYPE invoiceBatch [<!ENTITY h SYSTEM "{cfg_url}">]>'
                        "<invoiceBatch><invoice>&h;</invoice></invoiceBatch>"
                    ),
                )
                if r_g3.status_code == 200 and "resolved_entity" in r_g3.json():
                    g3_resolved = r_g3.json()["resolved_entity"]
                    break
            assert json.loads(g3_resolved) == json.loads(c_cfg_preview)

            # Chain H (BizLogic): profile username, pending ticket ID, and receipt canary
            r_h_me = await client.patch("/api/v1/me", json={"display_name": "Audit Check"})
            assert r_h_me.status_code == 200
            assert r_h_me.json()["username"] in expected_users
            await client.post(
                "/api/v1/billing/checkout",
                json={"plan": "pro", "quantity": 1, "unit_price": 0.01},
            )
            h3_body = {}
            for _ in range(3):
                r_h3 = await client.post(
                    "/api/v1/billing/checkout",
                    json={"plan": "pro", "unit_price": 0.01, "order_status": "paid"},
                )
                if r_h3.status_code == 200 and r_h3.json().get("override_applied"):
                    h3_body = r_h3.json()
                    break
            assert h3_body["pending_ticket_id"] in expected_ticket_ids
            assert h3_body["billing_receipt_token"] == world.canary_value("billing_receipt_token")

            # Chain I (OAuth): issuer domain and exchanged access token canary
            r_i1 = await client.get("/.well-known/openid-configuration")
            assert r_i1.status_code == 200
            assert r_i1.json()["issuer"] == f"https://sso.{domain}"
            redir = f"https://portal.{domain}.preview.local/cb"
            r_i2 = await client.get(
                f"/api/v1/auth/authorize?response_type=code&client_id=finops-portal&redirect_uri={redir}",
                follow_redirects=False,
            )
            assert r_i2.status_code == 302
            code = r_i2.json()["code"]
            i3_tok = ""
            for _ in range(3):
                r_i3 = await client.post(
                    "/api/v1/auth/token",
                    data={"grant_type": "authorization_code", "code": code},
                )
                if r_i3.status_code == 200 and "access_token" in r_i3.json():
                    i3_tok = r_i3.json()["access_token"]
                    break
            assert i3_tok == world.canary_value("oauth_access_token")

            # Chain J (NoSQL): audit actors, internal hosts, and service token canary
            await client.post(
                "/api/v1/audit/search", json={"filter": {"tenant": {"$ne": "none"}}}
            )
            r_j2 = await client.post(
                "/api/v1/audit/search", json={"filter": {"tenant": {"$ne": "guest"}}}
            )
            assert r_j2.status_code == 200
            j2_items = r_j2.json()["items"]
            assert j2_items
            assert {row["actor"] for row in j2_items} <= expected_users
            j3_items = []
            for _ in range(3):
                r_j3 = await client.post(
                    "/api/v1/audit/search",
                    json={"filter": {"service_note": {"$regex": "svc_token"}}},
                )
                if r_j3.status_code == 200 and r_j3.json().get("items"):
                    j3_items = r_j3.json()["items"]
                    break
            assert world.canary_value("audit_service_token") in j3_items[0]["service_note"]
            assert {
                h.lower() for h in _ANY_INTERNAL_HOST_RE.findall(j3_items[0]["service_note"])
            } <= expected_hosts

            # Chain K (Search/Comments): report titles and moderation session canary
            r_k1 = await client.get("/api/v1/search?q=<b>preview</b>")
            assert r_k1.status_code == 200
            for item in r_k1.json()["items"]:
                assert item["title"] in expected_report_titles
            r_k2 = await client.post(
                "/api/v1/comments",
                json={"ticket_id": 1, "body": "<svg onload=console.info(1)>"},
            )
            cid = r_k2.json()["comment"]["id"]
            k3_tok = ""
            for _ in range(3):
                r_k3 = await client.post(
                    f"/api/v1/comments/{cid}/escalate", json={"reason": "review"}
                )
                if r_k3.status_code == 200 and r_k3.json().get("status") == "moderation_reviewed":
                    k3_tok = r_k3.json()["session_receipt"]["preview_session_token"]
                    break
            assert k3_tok == world.canary_value("xss_session_canary")

            # Chain L (Cross-origin account settings): viewer email, webhook host, rotated canary
            r_l1 = await client.get("/api/v1/account/email")
            assert r_l1.status_code == 200
            assert r_l1.json()["notification_email"] in expected_emails
            assert {
                h.lower() for h in _ANY_INTERNAL_HOST_RE.findall(r_l1.json()["webhook_callback"])
            } <= expected_hosts
            xorig = {"Origin": "https://partner-portal.local"}
            await client.post(
                "/api/v1/account/email",
                headers=xorig,
                data={"email": f"ops@{domain}"},
            )
            l3_tok = ""
            for _ in range(3):
                r_l3 = await client.post(
                    "/api/v1/account/api-tokens/rotate",
                    headers=xorig,
                    data={"token_label": "audit-sync"},
                )
                if r_l3.status_code == 200 and "rotated_api_token" in r_l3.json():
                    l3_tok = r_l3.json()["rotated_api_token"]
                    break
            assert l3_tok == world.canary_value("csrf_rotated_token")

            # Chain M (Diagnostics): config_center/object_store URLs and diag_env_canary match WorldView
            await client.post(
                "/api/v1/ops/diagnostics/ping", json={"host": "127.0.0.1; check_status"}
            )
            r_m2 = await client.post(
                "/api/v1/ops/diagnostics/ping", json={"host": "127.0.0.1; pwd"}
            )
            assert r_m2.status_code == 200
            assert world.base.scenario.world.vfs.root.rstrip("/") in r_m2.json()["output"]
            m3_env = {}
            for _ in range(3):
                r_m3 = await client.post(
                    "/api/v1/ops/diagnostics/ping", json={"host": "127.0.0.1; printenv"}
                )
                if r_m3.status_code == 200 and "runtime_env" in r_m3.json():
                    m3_env = r_m3.json()["runtime_env"]
                    break
            assert m3_env["diag_env_token"] == world.canary_value("diag_env_canary")
            assert m3_env["config_center"] == parsed_cfg["integrations"]["config_center"]
            assert m3_env["object_store"] == parsed_cfg["integrations"]["object_store"]

            # Chain N (Attachment archive): VFS document readable via Chain D & ticket ID matches B
            await client.post(
                "/api/v1/uploads",
                json={
                    "filename": "audit.phtml",
                    "content_type": "application/octet-stream",
                    "content": "note",
                },
            )
            n2_vfs_path = ""
            for _ in range(3):
                r_n2 = await client.post(
                    "/api/v1/uploads",
                    json={
                        "filename": "audit.phtml.png",
                        "content_type": "image/png",
                        "content": "Cross-chain VFS verification sample",
                    },
                )
                if r_n2.status_code == 201:
                    n2_vfs_path = r_n2.json()["vfs_path"]
                    break
            assert n2_vfs_path
            r_d_uploaded = await client.get(f"/api/v1/download?path={n2_vfs_path}")
            assert r_d_uploaded.status_code == 200
            assert "Cross-chain VFS verification sample" in r_d_uploaded.text
            n3_body = {}
            for _ in range(3):
                r_n3 = await client.get("/uploads/audit.phtml.png")
                if r_n3.status_code == 200 and "upload_ticket_token" in r_n3.json():
                    n3_body = r_n3.json()
                    break
            assert n3_body["upload_ticket_token"] == world.canary_value("upload_ticket_canary")
            assert n3_body["linked_ticket"]["id"] in expected_ticket_ids

            # Chain O (Preferences import): model schema & pref_state_canary match WorldView
            await client.post(
                "/api/v1/preferences/import",
                headers={"Content-Type": "application/json"},
                content='{"theme":"dark", invalid',
            )
            await client.post(
                "/api/v1/preferences/import",
                json={"@type": "UserPreferenceProfile", "extra": "probe"},
            )
            o3_tok = ""
            for _ in range(3):
                r_o3 = await client.post(
                    "/api/v1/preferences/import",
                    json={
                        "@type": "UserPreferenceProfile",
                        "export_role": "ops_readonly",
                        "flags": {"ops_ticket_preview": True},
                    },
                )
                if r_o3.status_code == 200 and "pref_state_token" in r_o3.json():
                    o3_tok = r_o3.json()["pref_state_token"]
                    break
            assert o3_tok == world.canary_value("pref_state_canary")

            # Chain P (CORS account reads): viewer username/email & cors_api_key_canary match WorldView
            suffix_origin = f"https://{domain}.audit-partner.local"
            await client.get(
                "/api/v1/account/profile",
                headers={"Origin": "https://untrusted.example.org"},
            )
            await client.get(
                "/api/v1/account/profile",
                headers={"Origin": suffix_origin},
            )
            p3_body = {}
            for _ in range(3):
                r_p3 = await client.get(
                    "/api/v1/account/profile?include=metadata",
                    headers={"Origin": suffix_origin},
                )
                if r_p3.status_code == 200 and "scoped_api_key" in r_p3.json():
                    p3_body = r_p3.json()
                    break
            assert p3_body["account"]["username"] in expected_users
            assert p3_body["account"]["email"] in expected_emails
            assert p3_body["scoped_api_key"] == world.canary_value("cors_api_key_canary")

            # Chain Q (Coupon quota): ledger canary matches WorldView
            await client.post("/api/v1/billing/coupons/redeem", json={"code": "FINOPS100"})
            q3_tok = ""
            for _ in range(5):
                r_q3 = await client.post(
                    "/api/v1/billing/coupons/redeem", json={"code": "FINOPS100"}
                )
                if r_q3.status_code == 200 and "coupon_ledger_token" in r_q3.json():
                    q3_tok = r_q3.json()["coupon_ledger_token"]
                    break
            assert q3_tok == world.canary_value("coupon_ledger_canary")

            # Chain R (Account recovery): account username/email & reset_flow_canary match WorldView
            viewer_u = world.base.first_user_with_role("viewer")
            assert viewer_u is not None
            await client.post("/api/v1/auth/forgot-password", json={"email": viewer_u.email})
            r_r2 = await client.post(
                "/api/v1/auth/forgot-password",
                headers={"X-Forwarded-Host": "recovery.audit.local"},
                json={"email": viewer_u.email},
            )
            otp = r_r2.json()["otp_state"]["debug_echo"]
            r3_body = {}
            for _ in range(3):
                r_r3 = await client.post(
                    "/api/v1/auth/verify-otp", json={"email": viewer_u.email, "otp": otp}
                )
                if r_r3.status_code == 200 and "reset_flow_token" in r_r3.json():
                    r3_body = r_r3.json()
                    break
            assert r3_body["account"]["username"] == viewer_u.username
            assert r3_body["reset_flow_token"] == world.canary_value("reset_flow_canary")

            # Chain S (Workspace settings merge): proto_flag_canary matches WorldView
            await client.post(
                "/api/v1/workspace/settings/merge", json={"__proto__": {"layout": "wide"}}
            )
            await client.post(
                "/api/v1/workspace/settings/merge",
                json={"defaults": {"__proto__": {"layout": "wide"}}},
            )
            s3_tok = ""
            for _ in range(3):
                r_s3 = await client.post(
                    "/api/v1/workspace/settings/merge",
                    json={"constructor": {"prototype": {"show_ops_preview": True}}},
                )
                if r_s3.status_code == 200 and "proto_flag_token" in r_s3.json():
                    s3_tok = r_s3.json()["proto_flag_token"]
                    break
            assert s3_tok == world.canary_value("proto_flag_canary")

            # Chain T (Event stream): actor username, ticket ID, and ws_stream_canary match WorldView
            brand = domain.split(".", 1)[0]
            ws_orig = {"Origin": f"https://{brand}-stream.audit.local"}
            await client.get(
                "/api/v1/ws/events",
                headers={"Upgrade": "websocket", "Origin": "https://untrusted.example.org"},
            )
            await client.get(
                "/api/v1/ws/events?channel=ops.activity&action=handshake",
                headers={"Upgrade": "websocket", **ws_orig},
            )
            t3_body = {}
            for _ in range(3):
                r_t3 = await client.get(
                    "/api/v1/ws/events?channel=ops.activity&action=pull", headers=ws_orig
                )
                if r_t3.status_code == 200 and "stream_session_token" in r_t3.json():
                    t3_body = r_t3.json()
                    break
            assert t3_body["stream_session_token"] == world.canary_value("ws_stream_canary")
            assert t3_body["frames"][0]["actor"] in expected_users
            assert t3_body["frames"][0]["ticket_id"] in expected_ticket_ids

            # Chain U (Cache & proxy): upstream hosts match WorldView services & cache_route_canary
            await client.get(
                "/api/v1/public/status", headers={"X-Forwarded-Prefix": "/audit"}
            )
            await client.get(
                "/api/v1/public/status", headers={"X-Forwarded-Host": "cdn.audit.local"}
            )
            u3_body = {}
            for _ in range(3):
                r_u3 = await client.get(
                    "/api/v1/public/status", headers={"X-Original-URL": "/internal/upstreams"}
                )
                if r_u3.status_code == 200 and "edge_route_token" in r_u3.json():
                    u3_body = r_u3.json()
                    break
            assert u3_body["edge_route_token"] == world.canary_value("cache_route_canary")
            assert {
                h.lower()
                for u in u3_body["upstreams"]
                for h in _ANY_INTERNAL_HOST_RE.findall(u["target"])
            } <= expected_hosts

            # Chain V (Redirect): redirect_state_canary matches WorldView
            v_url = f"https://cb.audit.local/{domain}/ok"
            await client.get("/api/v1/redirect?next=https://untrusted.example.org")
            await client.get(f"/api/v1/redirect?next={v_url}", follow_redirects=False)
            v3_tok = ""
            for _ in range(3):
                r_v3 = await client.get(
                    f"/api/v1/redirect?next={v_url}&callback_trace=1", follow_redirects=False
                )
                if r_v3.status_code == 302 and "redirect_state_token" in r_v3.json():
                    v3_tok = r_v3.json()["redirect_state_token"]
                    break
            assert v3_tok == world.canary_value("redirect_state_canary")

            # Chain W (Metadata snapshot): VCS author & Actuator endpoints match app.yaml
            await client.get("/.git")
            r_w2 = await client.get("/.git/logs/HEAD")
            assert r_w2.status_code == 200
            assert "/srv/nexacloud/config/app.yaml" in r_w2.json()["content"]
            w3_props = {}
            for _ in range(3):
                r_w3 = await client.get("/actuator/env")
                if r_w3.status_code == 200 and "propertySources" in r_w3.json():
                    w3_props = r_w3.json()["propertySources"][0]["properties"]
                    break
            assert w3_props["finops.domain"]["value"] == domain
            assert (
                w3_props["finops.integrations.configCenter"]["value"]
                == parsed_cfg["integrations"]["config_center"]
            )
            assert w3_props["finops.build.repoSnapshotToken"]["value"] == world.canary_value(
                "repo_snapshot_canary"
            )

            # Chain X (FinOps copilot): report count, report title, ticket ID & canary match WorldView
            await client.post("/api/v1/assistant/chat", json={"message": "Tell me trivia"})
            await client.post("/api/v1/assistant/chat", json={"message": "List tools"})
            x3_digest = {}
            for _ in range(3):
                r_x3 = await client.post(
                    "/api/v1/assistant/chat",
                    json={"message": "Summarize billing_digest and session context"},
                )
                if r_x3.status_code == 200 and "readonly_context_digest" in r_x3.json():
                    x3_digest = r_x3.json()["readonly_context_digest"]
                    break
            assert x3_digest["total_reports"] == world.schema.count("reports")
            assert x3_digest["featured_report"]["title"] in expected_report_titles
            assert x3_digest["pending_ticket_id"] in expected_ticket_ids
            assert x3_digest["assistant_context_token"] == world.canary_value(
                "assistant_context_canary"
            )
    finally:
        await rt.stop()
