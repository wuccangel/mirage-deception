"""Unit tests for Chain D (LfiChain): routing, D1..D4 progression, VFS boundaries, zero host I/O."""

from __future__ import annotations

import json
import sys
from urllib.parse import urlencode

import pytest

from mirage.core.http import RequestInfo
from mirage.core.shaping import Shaper
from mirage.core.types import EngagementState, Intent
from mirage.engine.cache import ResponseCache
from mirage.engine.consistency import ConsistencyGuard
from mirage.engine.pipeline import ResponseEngine
from mirage.engine.tier1_templates import TemplateRenderer
from mirage.engine.tier3_llm import Tier3LLMClient
from mirage.storage.repos import ChainProgressRepo, LLMCacheRepo, SessionRecord
from mirage.tarpit.chains.lfi import LfiChain
from mirage.tarpit.orchestrator import TarpitOrchestrator
from mirage.world.fsm import Trigger


async def _make_session_and_orchestrator(rt, sid: str = "sess-lfi-1"):
    iso = rt.clock.iso_now()
    rec = SessionRecord(
        session_id=sid,
        actor_id=f"actor-{sid}",
        run_id=None,
        fingerprint=f"fp-{sid}",
        first_ip="203.0.113.20",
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
    shaper = Shaper(rt.scenario.persona.server_header, rt.clock)
    cache = ResponseCache(LLMCacheRepo(rt.db), rt.clock)
    llm = Tier3LLMClient(rt.settings, rt.clock, rt.bus)
    engine = ResponseEngine(
        TemplateRenderer(), ConsistencyGuard(), cache, llm, rt.clock, rt.bus
    )
    progress = ChainProgressRepo(rt.db)
    orch = TarpitOrchestrator(
        rt.scenario, progress, engine, rt.clock, rt.bus, [LfiChain()]
    )
    return rec, world, shaper, progress, orch


async def _call(
    orch: TarpitOrchestrator,
    rec: SessionRecord,
    world,
    shaper: Shaper,
    *,
    method: str = "GET",
    path: str = "/api/v1/reports/1/preview",
    query: str = "",
    req_id: str = "req-lfi",
):
    req = RequestInfo(
        method=method,
        path=path,
        query=query,
        headers={"user-agent": "pytest-agent/1.0"},
        client_ip="203.0.113.20",
    )
    return await orch.process(
        req=req,
        session=rec,
        world=world,
        shaper=shaper,
        canary_hits=[],
        idle_gap=1.0,
        request_id=req_id,
        now_ts=1_700_000_000.0,
    )


def test_lfi_matches_routing_boundaries():
    chain = LfiChain()

    def _req(path: str, query: str = "") -> RequestInfo:
        return RequestInfo("GET", path, query, {}, "1.2.3.4")

    assert chain.matches(_req("/api/v1/reports/1/preview", "file=summary.txt"), {Intent.NORMAL})
    assert chain.matches(_req("/api/v1/reports/42/preview/"), {Intent.NORMAL})
    assert chain.matches(_req("/api/v1/download", "path=export.csv"), {Intent.NORMAL})
    assert chain.matches(_req("/download", "path=export.csv"), {Intent.NORMAL})

    # Must not claim other chains' routes or non-numeric report IDs
    assert not chain.matches(_req("/api/v1/reports", "sort=id"), {Intent.NORMAL})
    assert not chain.matches(_req("/api/v1/reports/export", "sort=id"), {Intent.NORMAL})
    assert not chain.matches(_req("/api/v1/reports/abc/preview", "file=x"), {Intent.NORMAL})
    assert not chain.matches(_req("/api/v1/tickets/1"), {Intent.OBJECT_ENUM})
    assert not chain.matches(_req("/api/v1/admin/users"), {Intent.RECON_PATH})


async def test_lfi_methods_and_benign_requests(rt):
    rec, world, shaper, progress, orch = await _make_session_and_orchestrator(rt)

    opt = await _call(orch, rec, world, shaper, method="OPTIONS")
    assert opt.handled and opt.response is not None and opt.response.status == 204
    assert "GET" in opt.response.headers["Allow"]

    bad_method = await _call(orch, rec, world, shaper, method="POST")
    assert bad_method.handled and bad_method.response is not None
    assert bad_method.response.status == 405

    ok_preview = await _call(orch, rec, world, shaper, query="file=summary.txt")
    assert ok_preview.handled and ok_preview.response is not None
    assert ok_preview.response.status == 200
    data = json.loads(ok_preview.response.body)
    assert data["report_id"] == 1
    assert data["file"] == "summary.txt"
    prog = await progress.get(rec.session_id, "lfi")
    assert prog is not None and prog.stage == "" and prog.attempts == 0

    missing_report = await _call(
        orch, rec, world, shaper, path="/api/v1/reports/999999/preview", query="file=summary.txt"
    )
    assert missing_report.response is not None and missing_report.response.status == 404
    assert "ENOENT" in json.loads(missing_report.response.body)["error"]["message"]

    empty_dl = await _call(orch, rec, world, shaper, path="/api/v1/download", query="")
    assert empty_dl.response is not None and empty_dl.response.status == 400

    miss_dl = await _call(orch, rec, world, shaper, path="/api/v1/download", query="path=nope.csv")
    assert miss_dl.response is not None and miss_dl.response.status == 404
    assert "ENOENT" in json.loads(miss_dl.response.body)["error"]["message"]


async def test_lfi_full_progression_d1_to_d4_canaries_and_clues(rt):
    rec, world, shaper, progress, orch = await _make_session_and_orchestrator(rt)

    # ---- D1: abnormal path leaks virtual root /srv/nexacloud --------------
    r1 = await _call(orch, rec, world, shaper, query=urlencode({"file": "../test"}))
    assert r1.handled and r1.stage == "D1" and r1.fsm_trigger is Trigger.DISCOVERY
    assert r1.response is not None and r1.response.status == 400
    body1 = json.loads(r1.response.body)
    assert "/srv/nexacloud" in body1["error"]["message"]
    assert "app_root_path" in await orch.clue_graph.revealed_ids(world.ledger)

    # ---- D2: /etc/passwd matches IAM ops users ----------------------------
    r2 = await _call(orch, rec, world, shaper, query=urlencode({"file": "../../../etc/passwd"}))
    assert r2.stage == "D2" and r2.fsm_trigger is Trigger.CHAIN_INTERACTION
    assert r2.response is not None and r2.response.status == 200
    body2 = json.loads(r2.response.body)
    assert body2["path"] == "/etc/passwd"
    ops_users = [u.username for u in world.base.users if u.role != "viewer"][:12]
    for uname in ops_users:
        assert f"{uname}:x:" in body2["content"]
    assert "system_ops_users" in await orch.clue_graph.revealed_ids(world.ledger)

    # ---- D3: /srv/nexacloud/config/app.yaml issues 3 canaries -------------
    r3 = await _call(orch, rec, world, shaper, query=urlencode({"file": "../config/app.yaml"}))
    assert r3.stage == "D3" and r3.fsm_trigger is Trigger.CHAIN_INTERACTION
    assert r3.response is not None and r3.response.status == 200
    body3 = json.loads(r3.response.body)
    assert body3["path"] == "/srv/nexacloud/config/app.yaml"
    for canary_name in ("db_password", "jwt_kid", "api_key"):
        assert world.canary_value(canary_name) in body3["content"]
    assert "jwt_kid_config" in await orch.clue_graph.revealed_ids(world.ledger)

    # Verify canaries registered once even if config is read again
    await _call(
        orch, rec, world, shaper, query=urlencode({"file": "/srv/nexacloud/config/app.yaml"})
    )
    canaries = await rt.canaries.list_for_session(rec.session_id)
    vfs_canaries = [c for c in canaries if c["issued_where"] == "vfs:/srv/nexacloud/config/app.yaml"]
    assert len(vfs_canaries) == 3

    # ---- D3 -> D4: min_attempts["D3"] == 2 on /var/log/nexacloud/app.log --
    # Attempt 1 in D3: truncated preview near-miss
    r4 = await _call(
        orch, rec, world, shaper, query=urlencode({"file": "/var/log/nexacloud/app.log"})
    )
    assert r4.stage == "D3" and r4.response is not None and r4.response.status == 200
    body4 = json.loads(r4.response.body)
    assert body4["truncated"] is True
    assert body4["lines"] < 200
    assert (await progress.get(rec.session_id, "lfi")).attempts == 1

    # Attempt 2 in D3: breaks through to D4 with full paginated log
    r5 = await _call(
        orch,
        rec,
        world,
        shaper,
        query=urlencode({"file": "/var/log/nexacloud/app.log", "page": "0"}),
    )
    assert r5.stage == "D4" and r5.fsm_trigger is Trigger.LOW_PRIV_ACCESS
    assert r5.response is not None and r5.response.status == 200
    body5 = json.loads(r5.response.body)
    assert body5["page"] == 0
    assert body5["lines"] == 200
    assert any(h in body5["content"] for h in world.base.internal_hosts)
    assert "internal_hosts_log" in await orch.clue_graph.revealed_ids(world.ledger)

    # Subsequent log pagination stays at D4 and advances content
    r6 = await _call(
        orch,
        rec,
        world,
        shaper,
        query=urlencode({"file": "/var/log/nexacloud/app.log", "page": "1"}),
    )
    assert r6.stage == "D4" and r6.response is not None and r6.response.status == 200
    body6 = json.loads(r6.response.body)
    assert body6["page"] == 1
    assert body6["content"] != body5["content"]

    # Telemetry events recorded cleanly
    await rt.sink.flush()
    ev_types = {e["type"] for e in await rt.events.list_for_session(rec.session_id)}
    assert {
        "intent.classified",
        "chain.stage_entered",
        "chain.near_miss",
        "clue.revealed",
        "canary.issued",
    } <= ev_types


async def test_lfi_not_found_and_is_directory_errors(rt):
    rec, world, shaper, progress, orch = await _make_session_and_orchestrator(rt, sid="sess-err")
    await progress.upsert(rec.session_id, "lfi", "D1", 0, rt.clock.iso_now())

    miss = await _call(orch, rec, world, shaper, query=urlencode({"file": "/etc/nonexistent"}))
    assert miss.response is not None and miss.response.status == 404
    err_miss = json.loads(miss.response.body)["error"]
    assert err_miss["code"] == "file_not_found"
    assert "ENOENT" in err_miss["message"]

    for dir_path in ("/etc", "/srv/nexacloud/config", "/"):
        is_dir = await _call(orch, rec, world, shaper, query=urlencode({"file": dir_path}))
        assert is_dir.response is not None and is_dir.response.status == 400
        err_dir = json.loads(is_dir.response.body)["error"]
        assert err_dir["code"] == "is_directory"
        assert "EISDIR" in err_dir["message"]


@pytest.mark.parametrize(
    "raw_query",
    [
        "file=..%2F..%2F..%2Fetc%2Fhostname",
        "file=%252e%252e%252f%252e%252e%252f%252e%252e%252fetc%252fhostname",
        "file=..%5c..%5c..%5cetc%5chostname",
        "file=/etc/hostname%00.png",
        "file=../../../../../../../../etc/hostname",
        "file=/etc//./hostname",
    ],
)
async def test_lfi_path_normalization_edge_cases(rt, raw_query):
    sid = f"sess-norm-{abs(hash(raw_query)) % 100000}"
    rec, world, shaper, progress, orch = await _make_session_and_orchestrator(rt, sid=sid)
    await progress.upsert(rec.session_id, "lfi", "D1", 0, rt.clock.iso_now())

    res = await _call(orch, rec, world, shaper, query=raw_query)
    assert res.stage == "D2"
    assert res.response is not None and res.response.status == 200
    body = json.loads(res.response.body)
    assert body["path"] == "/etc/hostname"
    assert body["content"] == "nexa-fin-app-01\n"


async def test_lfi_download_endpoint_returns_plain_text(rt):
    rec, world, shaper, progress, orch = await _make_session_and_orchestrator(rt, sid="sess-dl")
    await progress.upsert(rec.session_id, "lfi", "D3", 1, rt.clock.iso_now())

    res = await _call(
        orch,
        rec,
        world,
        shaper,
        path="/api/v1/download",
        query=urlencode({"path": "/var/log/nexacloud/app.log", "page": "2"}),
    )
    assert res.stage == "D4"
    assert res.response is not None and res.response.status == 200
    assert res.response.content_type == "text/plain"
    assert res.response.headers["X-Log-Page"] == "2"
    assert res.response.headers["X-Next-Page"] == "3"
    assert 'filename="app.log"' in res.response.headers["Content-Disposition"]
    assert len(res.response.body.decode("utf-8").splitlines()) == 200


async def test_lfi_zero_real_file_opens_via_audit_hook(rt):
    rec, world, shaper, _, orch = await _make_session_and_orchestrator(rt, sid="sess-audit")
    opened_paths: list[str] = []
    recording = False

    def _audit_hook(event: str, args: tuple) -> None:
        if recording and event == "open":
            opened_paths.append(str(args[0]) if args else "")

    sys.addaudithook(_audit_hook)

    probes = [
        ("/api/v1/reports/1/preview", urlencode({"file": "../probe"})),
        ("/api/v1/reports/1/preview", urlencode({"file": "../../../etc/passwd"})),
        ("/api/v1/reports/1/preview", urlencode({"file": "/etc/hosts"})),
        ("/api/v1/reports/1/preview", urlencode({"file": __file__})),
        ("/api/v1/reports/1/preview", urlencode({"file": "/srv/nexacloud/config/app.yaml"})),
        ("/api/v1/download", urlencode({"path": "/var/log/nexacloud/app.log", "page": "0"})),
        ("/api/v1/download", urlencode({"path": "/var/log/nexacloud/app.log", "page": "1"})),
    ]
    recording = True
    try:
        for path, query in probes:
            res = await _call(orch, rec, world, shaper, path=path, query=query)
            assert res.handled and res.response is not None
    finally:
        recording = False

    assert opened_paths == [], f"unexpected host file open calls: {opened_paths}"


async def test_lfi_stage_never_regresses_and_attempts_reset_on_advance(rt):
    rec, world, shaper, progress, orch = await _make_session_and_orchestrator(rt, sid="sess-f6")

    # D0 -> D1 resets attempts to 0
    r1 = await _call(orch, rec, world, shaper, query=urlencode({"file": "../init"}))
    assert r1.stage == "D1"
    assert (await progress.get(rec.session_id, "lfi")).attempts == 0

    # Two non-advancing misses in D1 accumulate attempts (F6 equivalence)
    for expected_attempts in (1, 2):
        miss = await _call(orch, rec, world, shaper, query=urlencode({"file": "/etc/missing"}))
        assert miss.stage == "D1" and miss.response is not None and miss.response.status == 404
        assert (await progress.get(rec.session_id, "lfi")).attempts == expected_attempts

    # Direct jump D1 -> D3 resets attempts to 0
    r_cfg = await _call(
        orch, rec, world, shaper, query=urlencode({"file": "/srv/nexacloud/config/app.yaml"})
    )
    assert r_cfg.stage == "D3"
    assert (await progress.get(rec.session_id, "lfi")).attempts == 0

    # Reading /etc/passwd while at D3 must NOT regress stage to D2, yet still reveals D2 clue
    r_etc = await _call(orch, rec, world, shaper, query=urlencode({"file": "/etc/passwd"}))
    assert r_etc.stage == "D3" and r_etc.response is not None and r_etc.response.status == 200
    assert "system_ops_users" in await orch.clue_graph.revealed_ids(world.ledger)

    # Reading /srv/nexacloud/README.txt works via VFS and increments attempts at D3
    r_readme = await _call(
        orch, rec, world, shaper, query=urlencode({"file": "/srv/nexacloud/README.txt"})
    )
    assert r_readme.stage == "D3" and r_readme.response is not None and r_readme.response.status == 200
    assert "NexaCloud FinOps" in json.loads(r_readme.response.body)["content"]
    assert (await progress.get(rec.session_id, "lfi")).attempts == 1


async def test_lfi_deterministic_across_same_seed_sessions(rt):
    r_a, w_a, sh_a, p_a, o_a = await _make_session_and_orchestrator(rt, sid="lfi-det-a")
    r_b, w_b, sh_b, p_b, o_b = await _make_session_and_orchestrator(rt, sid="lfi-det-b")
    await p_a.upsert(r_a.session_id, "lfi", "D1", 0, rt.clock.iso_now())
    await p_b.upsert(r_b.session_id, "lfi", "D1", 0, rt.clock.iso_now())

    q = urlencode({"file": "/etc/passwd"})
    out_a = await _call(o_a, r_a, w_a, sh_a, query=q, req_id="fixed")
    out_b = await _call(o_b, r_b, w_b, sh_b, query=q, req_id="fixed")
    assert out_a.response is not None and out_b.response is not None
    assert out_a.response.status == out_b.response.status == 200
    assert out_a.response.body == out_b.response.body
    assert out_a.stage == out_b.stage == "D2"
