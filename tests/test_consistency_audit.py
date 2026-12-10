"""Cross-endpoint consistency audit tests (P2-F5).

Verifies that usernames, internal hostnames, virtual table names, and column
counts reported across endpoints agree with the session's WorldView.
"""

from __future__ import annotations

import json
import re

from mirage.core.types import Role

_HOST_RE = re.compile(r"\b([a-z0-9][a-z0-9\-]*\.nexacloud\.internal)\b", re.IGNORECASE)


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
