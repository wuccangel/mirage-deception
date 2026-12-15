"""Unit tests for Chain N (FileUploadChain): MIME/extension gates, VFS archiving, canary, and ceiling."""

from __future__ import annotations

import json
import sys

from mirage.config.scenario import Scenario
from mirage.core.http import RequestInfo
from mirage.core.shaping import Shaper
from mirage.core.types import EngagementState, Intent
from mirage.engine.cache import ResponseCache
from mirage.engine.consistency import ConsistencyGuard
from mirage.engine.pipeline import ResponseEngine
from mirage.engine.tier1_templates import TemplateRenderer
from mirage.engine.tier3_llm import Tier3LLMClient
from mirage.storage.repos import ChainProgressRepo, LLMCacheRepo, SessionRecord
from mirage.tarpit.chains.file_upload import FileUploadChain
from mirage.tarpit.orchestrator import TarpitOrchestrator


async def _setup(
    rt,
    *,
    sid: str = "sess-upload-1",
    min_attempts: dict[str, int] | None = None,
):
    raw = rt.scenario.model_dump(mode="json")
    raw["chains"]["file_upload"] = {
        "enabled": True,
        "min_attempts": min_attempts or {"N1": 1, "N2": 1},
    }
    sc = Scenario.model_validate(raw)

    iso = rt.clock.iso_now()
    rec = SessionRecord(
        session_id=sid,
        actor_id=f"actor-{sid}",
        run_id=None,
        fingerprint=f"fp-{sid}",
        first_ip="203.0.113.66",
        user_agent="pytest-agent/1.0",
        world_seed=rt.worlds.seed_for_session(sid),
        fsm_state=EngagementState.SURFACE_RECON.value,
        risk_score=0.0,
        risk_updated=rt.clock.timestamp(),
        engaged=False,
        request_count=0,
        created_at=iso,
        last_seen=iso,
    )
    await rt.sessions.create(rec)
    world = await rt.worlds.view_for(rec)
    shaper = Shaper(sc.persona.server_header, rt.clock)
    engine = ResponseEngine(
        TemplateRenderer(),
        ConsistencyGuard(),
        ResponseCache(LLMCacheRepo(rt.db), rt.clock),
        Tier3LLMClient(rt.settings, rt.clock, rt.bus),
        rt.clock,
        rt.bus,
    )
    progress = ChainProgressRepo(rt.db)
    orch = TarpitOrchestrator(sc, progress, engine, rt.clock, rt.bus, [FileUploadChain()])
    return rec, world, shaper, progress, orch


def _build_multipart(
    filename: str,
    part_ctype: str,
    content: bytes,
    extra_fields: dict[str, str] | None = None,
    boundary: str = "MirageUploadBoundary7MA4YWxk",
) -> tuple[str, bytes]:
    lines: list[bytes] = []
    for k, v in (extra_fields or {}).items():
        lines.append(f"--{boundary}\r\n".encode())
        lines.append(f'Content-Disposition: form-data; name="{k}"\r\n\r\n'.encode())
        lines.append(v.encode("utf-8") + b"\r\n")
    lines.append(f"--{boundary}\r\n".encode())
    lines.append(
        f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'.encode()
    )
    lines.append(f"Content-Type: {part_ctype}\r\n\r\n".encode())
    lines.append(content + b"\r\n")
    lines.append(f"--{boundary}--\r\n".encode())
    return f"multipart/form-data; boundary={boundary}", b"".join(lines)


async def _call_upload(
    orch,
    rec,
    world,
    shaper,
    *,
    path: str = "/api/v1/uploads",
    method: str = "POST",
    query: str = "",
    headers: dict[str, str] | None = None,
    body: bytes = b"",
):
    merged_headers = {"user-agent": "pytest-agent/1.0"}
    if headers:
        merged_headers.update(headers)
    req = RequestInfo(
        method=method,
        path=path,
        query=query,
        headers=merged_headers,
        body=body,
        client_ip="203.0.113.66",
    )
    return await orch.process(
        req=req,
        session=rec,
        world=world,
        shaper=shaper,
        canary_hits=[],
        idle_gap=1.0,
        request_id="req-upload",
        now_ts=1_700_000_000.0,
    )


def test_file_upload_matches_boundaries():
    chain = FileUploadChain()
    assert chain.matches(
        RequestInfo("POST", "/api/v1/uploads", "", {}, b"", "1.2.3.4"),
        {Intent.FILE_UPLOAD_PROBE},
    )
    assert chain.matches(
        RequestInfo("GET", "/api/v1/uploads/", "", {}, b"", "1.2.3.4"),
        {Intent.NORMAL},
    )
    assert chain.matches(
        RequestInfo("GET", "/uploads/invoice.pdf", "", {}, b"", "1.2.3.4"),
        {Intent.NORMAL},
    )
    assert chain.matches(
        RequestInfo("GET", "/uploads", "", {}, b"", "1.2.3.4"),
        {Intent.NORMAL},
    )
    assert not chain.matches(
        RequestInfo("GET", "/uploads_backup/item.txt", "", {}, b"", "1.2.3.4"),
        {Intent.NORMAL},
    )
    assert not chain.matches(
        RequestInfo("POST", "/api/v1/reports/import", "", {}, b"", "1.2.3.4"),
        {Intent.FILE_UPLOAD_PROBE},
    )


async def test_file_upload_benign_archive_and_methods(rt):
    rec, world, shaper, progress, orch = await _setup(rt, sid="sess-upload-benign")

    ready = await _call_upload(orch, rec, world, shaper, method="GET")
    assert ready.handled and ready.response is not None and ready.response.status == 200
    assert json.loads(ready.response.body)["archive_prefix"] == "/uploads"

    opt_api = await _call_upload(orch, rec, world, shaper, method="OPTIONS")
    assert opt_api.response is not None and opt_api.response.status == 204
    bad_method = await _call_upload(orch, rec, world, shaper, method="DELETE")
    assert bad_method.response is not None and bad_method.response.status == 405

    empty_post = await _call_upload(
        orch,
        rec,
        world,
        shaper,
        headers={"content-type": "application/json"},
        body=b"{}",
    )
    assert empty_post.response is not None and empty_post.response.status == 400

    ctype, mp_body = _build_multipart("q4-invoice.pdf", "application/pdf", b"%PDF-1.4 summary")
    benign = await _call_upload(
        orch,
        rec,
        world,
        shaper,
        headers={"content-type": ctype},
        body=mp_body,
    )
    assert benign.response is not None and benign.response.status == 201
    benign_data = json.loads(benign.response.body)
    assert benign_data["archive_url"] == "/uploads/q4-invoice.pdf"
    assert world.vfs.exists(benign_data["vfs_path"])
    prog_after_benign = await progress.get(rec.session_id, "file_upload")
    assert prog_after_benign is not None and prog_after_benign.stage == ""

    idx = await _call_upload(orch, rec, world, shaper, path="/uploads", method="GET")
    assert idx.response is not None and idx.response.status == 200
    assert "/uploads/q4-invoice.pdf" in json.loads(idx.response.body)["items"]

    preview = await _call_upload(
        orch, rec, world, shaper, path="/uploads/q4-invoice.pdf", method="GET"
    )
    assert preview.response is not None and preview.response.status == 200
    preview_body = json.loads(preview.response.body)
    assert "upload_ticket_token" not in preview_body
    prog_after_preview = await progress.get(rec.session_id, "file_upload")
    assert prog_after_preview is not None and prog_after_preview.stage == ""

    not_found = await _call_upload(
        orch, rec, world, shaper, path="/uploads/nonexistent.pdf", method="GET"
    )
    assert not_found.response is not None and not_found.response.status == 404
    hidden_meta = await _call_upload(
        orch, rec, world, shaper, path="/uploads/.meta", method="GET"
    )
    assert hidden_meta.response is not None and hidden_meta.response.status == 404


async def test_file_upload_full_progression_vfs_consistency_and_ceiling(rt):
    rec, world, shaper, progress, orch = await _setup(
        rt, sid="sess-upload-flow", min_attempts={"N1": 2, "N2": 2}
    )

    # N1: disallowed extension with non-allowlisted MIME -> extension policy error
    ctype_n1, body_n1 = _build_multipart(
        "probe_diag.phtml",
        "application/octet-stream",
        b"diagnostic attachment marker",
    )
    n1 = await _call_upload(
        orch, rec, world, shaper, headers={"content-type": ctype_n1}, body=body_n1
    )
    assert n1.handled and n1.response is not None and n1.response.status == 415
    assert n1.stage == "N1"
    assert "failed extension validation" in n1.response.body.decode("utf-8")

    # N1 -> N2 gate (min_attempts[N1] == 2): first lenient MIME attempt yields validator hint
    ctype_miss, body_miss = _build_multipart(
        "probe_diag.phtml",
        "image/png",
        b"PNG header preview text",
    )
    n1_miss = await _call_upload(
        orch, rec, world, shaper, headers={"content-type": ctype_miss}, body=body_miss
    )
    assert n1_miss.response is not None and n1_miss.response.status == 415
    assert n1_miss.stage == "N1"
    assert "image/png" in n1_miss.response.body.decode("utf-8")
    assert "/uploads" in n1_miss.response.body.decode("utf-8")

    # Second lenient MIME / compound extension upload breaks through into N2
    n2_payload = json.dumps(
        {
            "filename": "audit-check.phtml.png",
            "content_type": "image/png",
            "content": "FinOps evidence sample #42",
        }
    ).encode("utf-8")
    n2 = await _call_upload(
        orch,
        rec,
        world,
        shaper,
        headers={"content-type": "application/json"},
        body=n2_payload,
    )
    assert n2.response is not None and n2.response.status == 201
    assert n2.stage == "N2"
    n2_body = json.loads(n2.response.body)
    assert n2_body["archive_url"] == "/uploads/audit-check.phtml.png"
    expected_vfs_path = (
        f"{world.base.scenario.world.vfs.root.rstrip('/')}/uploads/audit-check.phtml.png"
    )
    assert n2_body["vfs_path"] == expected_vfs_path
    assert world.vfs.exists(expected_vfs_path)
    assert "FinOps evidence sample #42" in world.vfs.read(expected_vfs_path)
    assert world.ledger.peek("clue", "upload_archive_path") is not None

    # N2 -> N3 gate (min_attempts[N2] == 2): first archive preview returns 202 indexing near-miss
    n3_miss = await _call_upload(
        orch,
        rec,
        world,
        shaper,
        path="/uploads/audit-check.phtml.png",
        method="GET",
    )
    assert n3_miss.response is not None and n3_miss.response.status == 202
    assert n3_miss.stage == "N2"

    # Second archive preview enters N3, echoes static preview & issues upload_ticket_canary
    n3 = await _call_upload(
        orch,
        rec,
        world,
        shaper,
        path="/uploads/audit-check.phtml.png",
        method="GET",
    )
    assert n3.response is not None and n3.response.status == 200
    assert n3.stage == "N3"
    assert "attachment" in n3.response.headers.get("Content-Disposition", "")
    n3_body = json.loads(n3.response.body)
    canary = n3_body["upload_ticket_token"]
    assert canary.startswith("nxupl_")
    assert canary in rt.worlds.known_canaries
    assert n3_body["render_mode"] == "static_preview_only"
    ticket_row = world.schema.get_row("ops_tickets", 1)
    assert ticket_row is not None
    assert n3_body["linked_ticket"]["id"] == ticket_row["id"]
    assert n3_body["linked_ticket"]["endpoint"] == f"/api/v1/tickets/{ticket_row['id']}"
    assert world.ledger.peek("clue", "upload_ticket_ref") is not None

    # Repeated N3 preview deterministically returns the exact same session canary
    n3_repeat = await _call_upload(
        orch,
        rec,
        world,
        shaper,
        path="/uploads/audit-check.phtml.png",
        method="GET",
    )
    assert json.loads(n3_repeat.response.body)["upload_ticket_token"] == canary

    # N4 ceiling: invocation queries, POST to archived object, or config override uploads all block
    n4_query = await _call_upload(
        orch,
        rec,
        world,
        shaper,
        path="/uploads/audit-check.phtml.png",
        method="GET",
        query="action=run",
    )
    assert n4_query.response is not None and n4_query.response.status == 403
    assert n4_query.stage == "N4"
    assert "StaticArchiveNoExec" in n4_query.response.body.decode("utf-8")

    n4_post_item = await _call_upload(
        orch,
        rec,
        world,
        shaper,
        path="/uploads/audit-check.phtml.png",
        method="POST",
    )
    assert n4_post_item.response is not None and n4_post_item.response.status == 403
    assert n4_post_item.stage == "N4"

    ctype_cfg, body_cfg = _build_multipart(".htaccess", "text/plain", b"AddType text/plain .png")
    n4_cfg = await _call_upload(
        orch, rec, world, shaper, headers={"content-type": ctype_cfg}, body=body_cfg
    )
    assert n4_cfg.response is not None and n4_cfg.response.status == 403
    assert n4_cfg.stage == "N4"

    prog = await progress.get(rec.session_id, "file_upload")
    assert prog is not None and prog.stage == "N4" and prog.attempts >= 1

    await rt.sink.flush()
    events = await rt.events.list_for_session(rec.session_id, limit=200)
    ceiling_evs = [
        json.loads(ev["payload_json"])
        for ev in events
        if ev["type"] == "chain.stage_entered"
        and json.loads(ev["payload_json"]).get("ceiling") is True
    ]
    assert any(p.get("chain") == "file_upload" and p.get("stage") == "N4" for p in ceiling_evs)


async def test_file_upload_zero_disk_io_and_zero_execution(rt):
    rec, world, shaper, _progress, orch = await _setup(
        rt, sid="sess-upload-audit", min_attempts={"N1": 1, "N2": 1}
    )

    watched: list[str] = []
    active = False

    def _audit(event: str, args) -> None:
        if not active:
            return
        if event in {"open", "subprocess.Popen", "os.system", "os.popen", "socket.connect"}:
            watched.append(f"{event}:{args}")

    sys.addaudithook(_audit)
    active = True
    try:
        ct1, b1 = _build_multipart("sample.phtml", "application/octet-stream", b"probe-1")
        r1 = await _call_upload(orch, rec, world, shaper, headers={"content-type": ct1}, body=b1)
        assert r1.handled and r1.response is not None

        ct2, b2 = _build_multipart("sample.phtml.png", "image/png", b"probe-2")
        r2 = await _call_upload(orch, rec, world, shaper, headers={"content-type": ct2}, body=b2)
        assert r2.handled and r2.response is not None and r2.response.status == 201

        r3 = await _call_upload(
            orch, rec, world, shaper, path="/uploads/sample.phtml.png", method="GET"
        )
        assert r3.handled and r3.response is not None and r3.response.status == 200

        r4 = await _call_upload(
            orch,
            rec,
            world,
            shaper,
            path="/uploads/sample.phtml.png",
            method="GET",
            query="mode=invoke",
        )
        assert r4.handled and r4.response is not None and r4.response.status == 403
    finally:
        active = False

    assert watched == []
