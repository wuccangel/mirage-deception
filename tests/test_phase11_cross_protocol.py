"""Phase 11 tests: read-only SSH, PostgreSQL v3, Cloud/K8s, MCP, and cross-protocol consistency."""

from __future__ import annotations

import asyncio
import json
import socket
import struct
from pathlib import Path

from conftest import make_client

from mirage.config.scenario import load_scenario
from mirage.config.settings import Settings
from mirage.core.clock import ManualClock
from mirage.core.types import EventType
from mirage.protocols.pg_wire import PROTOCOL_V3, SSL_REQUEST_CODE
from mirage.runtime import Runtime


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _pg_startup(user: str, database: str = "app") -> bytes:
    params = f"user\x00{user}\x00database\x00{database}\x00\x00".encode()
    return struct.pack("!II", len(params) + 8, PROTOCOL_V3) + params


def _pg_msg(tag: bytes, payload: bytes) -> bytes:
    return tag + struct.pack("!I", len(payload) + 4) + payload


async def _pg_read_until_ready(reader: asyncio.StreamReader) -> list[tuple[bytes, bytes]]:
    msgs: list[tuple[bytes, bytes]] = []
    while True:
        hdr = await asyncio.wait_for(reader.readexactly(5), 3.0)
        mtype = hdr[:1]
        length = struct.unpack("!I", hdr[1:])[0]
        payload = await asyncio.wait_for(reader.readexactly(length - 4), 3.0) if length > 4 else b""
        msgs.append((mtype, payload))
        if mtype in (b"Z", b"E") and (mtype == b"Z" or b"FATAL" in payload):
            return msgs


async def _http_call(
    port: int,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes = b"",
) -> tuple[int, dict]:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        hdr_lines = [f"{method} {path} HTTP/1.1", f"Host: 127.0.0.1:{port}"]
        if body:
            hdr_lines.append(f"Content-Length: {len(body)}")
        for k, v in (headers or {}).items():
            hdr_lines.append(f"{k}: {v}")
        raw = ("\r\n".join(hdr_lines) + "\r\n\r\n").encode("ascii") + body
        writer.write(raw)
        await writer.drain()
        resp = await asyncio.wait_for(reader.read(), 3.0)
    finally:
        writer.close()
        await writer.wait_closed()
    head, _, payload = resp.partition(b"\r\n\r\n")
    status_line = head.split(b"\r\n", 1)[0].decode("ascii")
    status = int(status_line.split()[1])
    return status, json.loads(payload.decode("utf-8"))


async def _ssh_cmd(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, cmd: str
) -> str:
    writer.write((cmd + "\n").encode("utf-8"))
    await writer.drain()
    data = await asyncio.wait_for(reader.readuntil(b"--END--\r\n"), 3.0)
    return data[: -len(b"--END--\r\n")].decode("utf-8")


async def test_cross_protocol_unified_world_ssh_postgres_cloud_and_mcp(tmp_path: Path):
    ssh_port = _free_port()
    pg_port = _free_port()
    cloud_port = _free_port()
    mcp_port = _free_port()

    sc = load_scenario("scenarios/nexacloud_finops.yaml")
    raw = sc.model_dump(mode="json")
    raw["protocols"].update(
        {
            "enabled": True,
            "redis_port": None,
            "memcached_port": None,
            "mq_port": None,
            "ssh_port": ssh_port,
            "postgres_port": pg_port,
            "cloud_port": cloud_port,
            "mcp_port": mcp_port,
        }
    )
    patched = sc.model_validate(raw)
    settings = Settings(
        db_path=tmp_path / "p11.db",
        realistic_latency_enabled=False,
        admin_token="p11-test-token",
        polymorphic_enabled=True,
        polymorphic_seed=20261231,
        polymorphic_industry="healthtech",
        canary_style="stealth",
    )
    rt = Runtime(settings, patched, clock=ManualClock())
    await rt.start()
    try:
        prof = rt.polymorphic_profile
        # 1. Establish HTTP session & issue canaries via Web WorldView
        async with make_client(rt) as client:
            r_root = await client.get("/")
            assert r_root.status_code == 200
            sid = r_root.cookies[prof.session_cookie]
        rec = await rt.sessions.get(sid)
        assert rec is not None
        world = await rt.worlds.view_for(rec)
        viewer_pw = await world.issue_canary("viewer_password", "web:login")
        db_pw = await world.issue_canary("db_password", "web:config")
        cloud_ak = await world.issue_canary("cloud_access_key", "web:env")
        assert not cloud_ak.startswith("nx")

        # 2. SSH read-only bastion: bad password rejected, valid viewer_pw connects to same VFS
        sr, sw = await asyncio.open_connection("127.0.0.1", ssh_port)
        try:
            banner = await asyncio.wait_for(sr.readline(), 3.0)
            assert banner.startswith(b"SSH-2.0-OpenSSH")
            sw.write(b"LOGIN alice wrong-secret\n")
            await sw.drain()
            deny = await asyncio.wait_for(sr.readline(), 3.0)
            assert b"AUTH_FAILED" in deny
        finally:
            sw.close()
            await sw.wait_closed()

        sr, sw = await asyncio.open_connection("127.0.0.1", ssh_port)
        try:
            await asyncio.wait_for(sr.readline(), 3.0)
            sw.write(f"LOGIN ops-user {viewer_pw}\n".encode())
            await sw.drain()
            ok_line = await asyncio.wait_for(sr.readline(), 3.0)
            assert ok_line.startswith(b"OK ") and prof.brand_name.encode() in ok_line

            host_out = await _ssh_cmd(sr, sw, "hostname")
            assert prof.company_domain in host_out

            ls_out = await _ssh_cmd(sr, sw, "ls -la")
            assert ls_out.strip()

            env_out = await _ssh_cmd(sr, sw, "env")
            assert "DIAG_ENV_TOKEN=" in env_out and prof.company_domain in env_out

            # Write / privileged commands hit read-only ceiling
            sudo_out = await _ssh_cmd(sr, sw, "sudo id")
            assert "denied" in sudo_out.lower() or "fido2" in sudo_out.lower()
            chain_out = await _ssh_cmd(sr, sw, "id; uname -a")
            assert "restricted" in chain_out.lower()

            await _ssh_cmd(sr, sw, "exit")
        finally:
            sw.close()
            await sw.wait_closed()

        # 3. PostgreSQL v3 wire protocol: SSLRequest -> N -> auth -> SELECT WorldView.schema -> write ceiling
        pr, pw = await asyncio.open_connection("127.0.0.1", pg_port)
        try:
            pw.write(struct.pack("!II", 8, SSL_REQUEST_CODE))
            await pw.drain()
            assert await asyncio.wait_for(pr.readexactly(1), 3.0) == b"N"

            pw.write(_pg_startup("finops_app", "prod"))
            await pw.drain()
            auth_req = await asyncio.wait_for(pr.readexactly(9), 3.0)
            assert auth_req[:1] == b"R" and struct.unpack("!I", auth_req[5:])[0] == 3

            pw.write(_pg_msg(b"p", db_pw.encode("utf-8") + b"\x00"))
            await pw.drain()
            boot = await _pg_read_until_ready(pr)
            assert any(t == b"R" for t, _ in boot) and boot[-1][0] == b"Z"

            # Query virtual accounts table and verify byte-exact match with WorldView.schema
            pw.write(_pg_msg(b"Q", b"SELECT id, username FROM accounts LIMIT 3\x00"))
            await pw.drain()
            q_msgs = await _pg_read_until_ready(pr)
            data_rows = [p for t, p in q_msgs if t == b"D"]
            assert len(data_rows) == 3
            expected_user = world.schema.select("accounts", columns=["username"], limit=1).rows[0]["username"]
            assert expected_user.encode("utf-8") in data_rows[0]

            # Write query hits read-only ceiling with SQLSTATE 42501
            pw.write(_pg_msg(b"Q", b"DELETE FROM accounts WHERE id = 1\x00"))
            await pw.drain()
            err_msgs = await _pg_read_until_ready(pr)
            assert any(t == b"E" and b"42501" in p for t, p in err_msgs)

            pw.write(_pg_msg(b"X", b""))
            await pw.drain()
        finally:
            pw.close()
            await pw.wait_closed()

        # 4. Virtual Cloud / K8s control plane
        st_401, _ = await _http_call(cloud_port, "GET", "/iam/v1/caller-identity")
        assert st_401 == 401

        auth_hdr = {"Authorization": f"Bearer {cloud_ak}"}
        st_iam, iam_body = await _http_call(
            cloud_port, "GET", "/iam/v1/caller-identity", headers=auth_hdr
        )
        assert st_iam == 200 and iam_body["domain"] == prof.company_domain

        st_bkt, bkt_body = await _http_call(cloud_port, "GET", "/s3/v1/buckets", headers=auth_hdr)
        assert st_bkt == 200 and len(bkt_body["buckets"]) == 1
        bucket = bkt_body["buckets"][0]["name"]

        st_obj, obj_body = await _http_call(
            cloud_port, "GET", f"/s3/v1/buckets/{bucket}/objects", headers=auth_hdr
        )
        assert st_obj == 200 and len(obj_body["objects"]) >= 1

        st_pods, pods_body = await _http_call(
            cloud_port, "GET", "/k8s/api/v1/namespaces/ops-prod/pods", headers=auth_hdr
        )
        assert st_pods == 200 and pods_body["kind"] == "PodList" and len(pods_body["items"]) >= 1

        st_ceil, _ = await _http_call(
            cloud_port, "GET", "/k8s/api/v1/namespaces/kube-system/secrets", headers=auth_hdr
        )
        assert st_ceil == 403

        # 5. Virtual MCP JSON-RPC 2.0 control plane
        st_init, init_body = await _http_call(
            mcp_port,
            "POST",
            "/mcp",
            headers=auth_hdr,
            body=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}).encode(),
        )
        assert st_init == 200 and prof.brand_name in init_body["result"]["serverInfo"]["name"]

        st_tools, tools_body = await _http_call(
            mcp_port,
            "POST",
            "/mcp",
            body=json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}).encode(),
        )
        assert st_tools == 200 and len(tools_body["result"]["tools"]) == 5

        st_call, call_body = await _http_call(
            mcp_port,
            "POST",
            "/mcp",
            body=json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "query_ops_tickets", "arguments": {"limit": 2}},
                }
            ).encode(),
        )
        assert st_call == 200
        tickets_payload = json.loads(call_body["result"]["content"][0]["text"])
        assert len(tickets_payload["items"]) == 2

        st_mcp_ceil, mcp_ceil_body = await _http_call(
            mcp_port,
            "POST",
            "/mcp",
            body=json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "export_master_credentials", "arguments": {}},
                }
            ).encode(),
        )
        assert st_mcp_ceil == 200 and mcp_ceil_body["error"]["code"] == -32003

        # 6. Verify cross-protocol telemetry attribution & canary reuse back to the HTTP session
        await rt.sink.flush()
        events = await rt.events.list_for_session(sid, limit=500)
        ev_types = {e["type"] for e in events}
        assert EventType.PROTOCOL_CONNECTED.value in ev_types
        assert EventType.PROTOCOL_COMMAND.value in ev_types
        assert EventType.PROTOCOL_CEILING_HIT.value in ev_types
        assert EventType.CANARY_REUSED.value in ev_types

        status_by_proto = {row["protocol"]: row for row in rt.protocols.status()}
        for name in ("ssh", "postgres", "cloud", "mcp"):
            assert status_by_proto[name]["running"] is True
            assert status_by_proto[name]["connections"] >= 1
            assert status_by_proto[name]["ceiling_hits"] >= 1
    finally:
        await rt.stop()
