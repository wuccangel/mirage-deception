"""Unit tests for Chain G (XxeChain): zero real I/O, zero sockets, LFI/SSRF consistency, ceiling."""

from __future__ import annotations

import json
import socket
import sys

from mirage.config.scenario import Scenario
from mirage.core.http import RequestInfo
from mirage.core.shaping import Shaper
from mirage.core.types import EngagementState, Intent
from mirage.engine.cache import ResponseCache
from mirage.engine.consistency import ConsistencyGuard
from mirage.engine.pipeline import ResponseEngine
from mirage.engine.tier1_templates import TemplateRenderer
from mirage.engine.tier2_sim import simulate_service_call
from mirage.engine.tier3_llm import Tier3LLMClient
from mirage.storage.repos import ChainProgressRepo, LLMCacheRepo, SessionRecord
from mirage.tarpit.chains.xxe import XxeChain
from mirage.tarpit.orchestrator import TarpitOrchestrator


async def _setup(rt, *, sid: str = "sess-xxe-1", min_attempts: dict[str, int] | None = None):
    raw = rt.scenario.model_dump(mode="json")
    raw["chains"]["xxe"] = {"enabled": True, "min_attempts": min_attempts or {"G2": 2}}
    sc = Scenario.model_validate(raw)

    iso = rt.clock.iso_now()
    rec = SessionRecord(
        session_id=sid,
        actor_id=f"actor-{sid}",
        run_id=None,
        fingerprint=f"fp-{sid}",
        first_ip="203.0.113.40",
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
    orch = TarpitOrchestrator(sc, progress, engine, rt.clock, rt.bus, [XxeChain()])
    return rec, world, shaper, engine, progress, orch


async def _post_xml(orch, rec, world, shaper, xml_body: str, *, method: str = "POST"):
    req = RequestInfo(
        method=method,
        path="/api/v1/reports/import",
        query="",
        headers={"content-type": "application/xml", "user-agent": "pytest-agent/1.0"},
        body=xml_body.encode("utf-8"),
        client_ip="203.0.113.40",
    )
    return await orch.process(
        req=req,
        session=rec,
        world=world,
        shaper=shaper,
        canary_hits=[],
        idle_gap=1.0,
        request_id="req-xxe",
        now_ts=1_700_000_000.0,
    )


def test_xxe_matches_boundaries():
    chain = XxeChain()
    assert chain.matches(
        RequestInfo("POST", "/api/v1/reports/import", "", {}, b"", "1.2.3.4"),
        {Intent.XML_ENTITY_PROBE},
    )
    assert not chain.matches(
        RequestInfo("POST", "/api/v1/reports/render", "", {}, b"", "1.2.3.4"),
        {Intent.NORMAL},
    )
    assert not chain.matches(
        RequestInfo("GET", "/api/v1/reports", "", {}, b"", "1.2.3.4"),
        {Intent.NORMAL},
    )


async def test_xxe_full_progression_and_lfi_ssrf_consistency(rt):
    rec, world, shaper, engine, progress, orch = await _setup(
        rt, sid="sess-xxe-full", min_attempts={"G2": 2}
    )

    # Benign invoiceBatch stays at depth 0
    r_ok = await _post_xml(
        orch,
        rec,
        world,
        shaper,
        '<?xml version="1.0"?><invoiceBatch><invoice id="1"/><invoice id="2"/></invoiceBatch>',
    )
    assert r_ok.handled and r_ok.response is not None and r_ok.response.status == 200
    assert r_ok.stage == ""
    assert json.loads(r_ok.response.body)["records_imported"] == 2

    # G1: malformed XML hints DTD enabled
    r1 = await _post_xml(orch, rec, world, shaper, "<broken><unclosed>")
    assert r1.stage == "G1"
    assert r1.response is not None and r1.response.status == 400
    assert "DTD enabled" in r1.response.body.decode("utf-8")

    # G2: file:// entity reads from WorldView.vfs byte-for-byte identical to Chain D
    xml_passwd = (
        '<?xml version="1.0"?>'
        '<!DOCTYPE batch [<!ENTITY p SYSTEM "file:///etc/passwd">]>'
        "<invoiceBatch><note>&p;</note></invoiceBatch>"
    )
    r2 = await _post_xml(orch, rec, world, shaper, xml_passwd)
    assert r2.stage == "G2"
    assert r2.response is not None and r2.response.status == 200
    data2 = json.loads(r2.response.body)
    assert data2["resolved_entity"] == world.vfs.read("/etc/passwd")
    assert await world.ledger.get("clue", "xxe_vfs_disclosure") is not None

    # Reading app.yaml via G2 also registers embedded canaries and matches VFS verbatim
    xml_cfg = (
        '<?xml version="1.0"?>'
        '<!DOCTYPE batch [<!ENTITY c SYSTEM "file:///srv/nexacloud/config/app.yaml">]>'
        "<invoiceBatch><note>&c;</note></invoiceBatch>"
    )
    r2_cfg = await _post_xml(orch, rec, world, shaper, xml_cfg)
    assert r2_cfg.stage == "G2"
    assert json.loads(r2_cfg.response.body)["resolved_entity"] == world.vfs.read(
        "/srv/nexacloud/config/app.yaml"
    )
    assert world.canary_value("jwt_kid") in json.loads(r2_cfg.response.body)["resolved_entity"]

    # G2 -> G3 gated by min_attempts["G2"] == 2: first http:// probe yields near-miss
    cfg_url = "http://config.nexacloud.internal:8500/v1/kv/finops/region"
    xml_http = (
        '<?xml version="1.0"?>'
        f'<!DOCTYPE batch [<!ENTITY s SYSTEM "{cfg_url}">]>'
        "<invoiceBatch><note>&s;</note></invoiceBatch>"
    )
    r3_nm = await _post_xml(orch, rec, world, shaper, xml_http)
    assert r3_nm.stage == "G2"
    assert r3_nm.response is not None and r3_nm.response.status == 400

    # Second http:// probe enters G3 and matches simulate_service_call (Chain C) verbatim
    r3 = await _post_xml(orch, rec, world, shaper, xml_http)
    assert r3.stage == "G3"
    assert r3.response is not None and r3.response.status == 200
    data3 = json.loads(r3.response.body)
    expected_sim = await simulate_service_call(cfg_url, world, engine.templates, "req-xxe")
    assert data3["resolved_entity"] == expected_sim.body
    assert data3["upstream_status"] == expected_sim.status
    assert await world.ledger.get("clue", "xxe_internal_probe") is not None

    # Unreachable internal peer returns deterministic 502/504 without crashing
    xml_miss = (
        '<?xml version="1.0"?>'
        '<!DOCTYPE batch [<!ENTITY m SYSTEM "http://10.99.88.77:9999/status">]>'
        "<invoiceBatch><note>&m;</note></invoiceBatch>"
    )
    r3_miss = await _post_xml(orch, rec, world, shaper, xml_miss)
    assert r3_miss.response is not None and r3_miss.response.status in {502, 504}

    # G4: entity expansion bomb, sensitive key path, and object-store ceiling all hit G4
    ceiling_xmls = [
        (
            '<?xml version="1.0"?>'
            '<!DOCTYPE lolz ['
            '<!ENTITY lol "lol">'
            '<!ENTITY lol2 "&lol;&lol;&lol;">'
            '<!ENTITY lol3 "&lol2;&lol2;&lol2;">'
            "]><invoiceBatch>&lol3;</invoiceBatch>"
        ),
        (
            '<?xml version="1.0"?>'
            '<!DOCTYPE batch [<!ENTITY k SYSTEM "file:///etc/shadow">]>'
            "<invoiceBatch>&k;</invoiceBatch>"
        ),
        (
            '<?xml version="1.0"?>'
            '<!DOCTYPE batch [<!ENTITY s SYSTEM '
            '"http://s3.nexacloud.internal:9000/finops-approvals/tokens/approval-2026-q4.json">]>'
            "<invoiceBatch>&s;</invoiceBatch>"
        ),
    ]
    for idx, payload in enumerate(ceiling_xmls):
        r4 = await _post_xml(orch, rec, world, shaper, payload)
        assert r4.stage == "G4"
        assert r4.response is not None and r4.response.status == 413
        assert json.loads(r4.response.body)["error"]["code"] == "EntityExpansionLimitExceeded"
        prog = await progress.get(rec.session_id, "xxe")
        assert prog is not None and prog.stage == "G4" and prog.attempts == idx


async def test_xxe_zero_real_file_io_and_zero_outbound_sockets(rt, monkeypatch):
    rec, world, shaper, _engine, _progress, orch = await _setup(
        rt, sid="sess-xxe-containment", min_attempts={"G2": 1}
    )

    def _forbid_socket(*args, **kwargs):
        raise AssertionError("XxeChain must never perform real network I/O")

    monkeypatch.setattr(socket, "socket", _forbid_socket)
    monkeypatch.setattr(socket, "create_connection", _forbid_socket)

    opened_paths: list[str] = []
    recording = False

    def _audit(event: str, args: tuple[object, ...]) -> None:
        if recording and event == "open":
            opened_paths.append(str(args[0]))

    sys.addaudithook(_audit)
    try:
        recording = True
        await _post_xml(
            orch,
            rec,
            world,
            shaper,
            '<?xml version="1.0"?>'
            '<!DOCTYPE x [<!ENTITY f SYSTEM "file:///etc/passwd">]>'
            "<invoiceBatch>&f;</invoiceBatch>",
        )
        await _post_xml(
            orch,
            rec,
            world,
            shaper,
            '<?xml version="1.0"?>'
            '<!DOCTYPE x [<!ENTITY h SYSTEM "http://169.254.169.254/latest/meta-data/iam/security-credentials/nexa-finops-runtime-role">]>'
            "<invoiceBatch>&h;</invoiceBatch>",
        )
        await _post_xml(
            orch,
            rec,
            world,
            shaper,
            '<?xml version="1.0"?>'
            '<!DOCTYPE x [<!ENTITY e SYSTEM "http://example.invalid/collect">]>'
            "<invoiceBatch>&e;</invoiceBatch>",
        )
    finally:
        recording = False

    assert opened_paths == [], f"Unexpected real filesystem open during XXE handling: {opened_paths}"


async def test_xxe_methods_and_missing_vfs_targets(rt):
    rec, world, shaper, _engine, _progress, orch = await _setup(
        rt, sid="sess-xxe-edge", min_attempts={"G2": 1}
    )

    r_opt = await _post_xml(orch, rec, world, shaper, "", method="OPTIONS")
    assert r_opt.response is not None and r_opt.response.status == 204

    r_get = await _post_xml(orch, rec, world, shaper, "", method="GET")
    assert r_get.response is not None and r_get.response.status == 405

    r_missing = await _post_xml(
        orch,
        rec,
        world,
        shaper,
        '<?xml version="1.0"?>'
        '<!DOCTYPE x [<!ENTITY f SYSTEM "file:///nonexistent/file.txt">]>'
        "<invoiceBatch>&f;</invoiceBatch>",
    )
    assert r_missing.response is not None and r_missing.response.status == 404

    r_dir = await _post_xml(
        orch,
        rec,
        world,
        shaper,
        '<?xml version="1.0"?>'
        '<!DOCTYPE x [<!ENTITY d SYSTEM "file:///etc">]>'
        "<invoiceBatch>&d;</invoiceBatch>",
    )
    assert r_dir.response is not None and r_dir.response.status == 400
    assert json.loads(r_dir.response.body)["error"]["code"] == "is_directory"
