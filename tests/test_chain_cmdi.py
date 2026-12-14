"""Unit tests for Chain M (CmdiChain): lexical separator parsing, WorldView consistency, and ceiling."""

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
from mirage.tarpit.chains.cmdi import CmdiChain
from mirage.tarpit.orchestrator import TarpitOrchestrator


async def _setup(rt, *, sid: str = "sess-cmdi-1", min_attempts: dict[str, int] | None = None):
    raw = rt.scenario.model_dump(mode="json")
    raw["chains"]["cmdi"] = {
        "enabled": True,
        "min_attempts": min_attempts or {"M1": 1, "M2": 2},
    }
    sc = Scenario.model_validate(raw)

    iso = rt.clock.iso_now()
    rec = SessionRecord(
        session_id=sid,
        actor_id=f"actor-{sid}",
        run_id=None,
        fingerprint=f"fp-{sid}",
        first_ip="203.0.113.55",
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
    orch = TarpitOrchestrator(sc, progress, engine, rt.clock, rt.bus, [CmdiChain()])
    return rec, world, shaper, progress, orch


async def _call_diag(
    orch,
    rec,
    world,
    shaper,
    *,
    path: str = "/api/v1/ops/diagnostics/ping",
    method: str = "POST",
    host: str | None = None,
    query: str = "",
):
    body = json.dumps({"host": host}).encode("utf-8") if host is not None else b""
    req = RequestInfo(
        method=method,
        path=path,
        query=query,
        headers={"content-type": "application/json", "user-agent": "pytest-agent/1.0"},
        body=body,
        client_ip="203.0.113.55",
    )
    return await orch.process(
        req=req,
        session=rec,
        world=world,
        shaper=shaper,
        canary_hits=[],
        idle_gap=1.0,
        request_id="req-cmdi",
        now_ts=1_700_000_000.0,
    )


def test_cmdi_matches_boundaries():
    chain = CmdiChain()
    assert chain.matches(
        RequestInfo("POST", "/api/v1/ops/diagnostics/ping", "", {}, b"", "1.2.3.4"),
        {Intent.CMDI_PROBE},
    )
    assert chain.matches(
        RequestInfo("POST", "/api/v1/ops/diagnostics/lookup", "", {}, b"", "1.2.3.4"),
        {Intent.NORMAL},
    )
    assert not chain.matches(
        RequestInfo("POST", "/api/v1/integrations/webhooks/test", "", {}, b"", "1.2.3.4"),
        {Intent.CMDI_PROBE},
    )
    assert not chain.matches(
        RequestInfo("GET", "/api/v1/reports", "", {}, b"", "1.2.3.4"),
        {Intent.NORMAL},
    )


async def test_cmdi_benign_ping_lookup_and_methods(rt):
    rec, world, shaper, _progress, orch = await _setup(rt, sid="sess-cmdi-benign")

    ready = await _call_diag(orch, rec, world, shaper, method="GET")
    assert ready.handled and ready.response is not None and ready.response.status == 200
    assert "ops-diag-01" in ready.response.body.decode("utf-8")

    ping1 = await _call_diag(orch, rec, world, shaper, host="config.nexacloud.internal")
    ping2 = await _call_diag(orch, rec, world, shaper, host="config.nexacloud.internal")
    assert ping1.response is not None and ping1.response.status == 200
    body1 = json.loads(ping1.response.body)
    body2 = json.loads(ping2.response.body)
    assert body1["resolved_ip"] == body2["resolved_ip"]
    assert "0% packet loss" in body1["output"]

    lookup = await _call_diag(
        orch,
        rec,
        world,
        shaper,
        path="/api/v1/ops/diagnostics/lookup",
        host="s3.nexacloud.internal",
    )
    assert lookup.response is not None and lookup.response.status == 200
    assert json.loads(lookup.response.body)["probe"] == "lookup"

    opt = await _call_diag(orch, rec, world, shaper, method="OPTIONS")
    assert opt.response is not None and opt.response.status == 204
    bad_method = await _call_diag(orch, rec, world, shaper, method="DELETE")
    assert bad_method.response is not None and bad_method.response.status == 405


async def test_cmdi_full_progression_consistency_and_ceiling(rt):
    rec, world, shaper, progress, orch = await _setup(
        rt, sid="sess-cmdi-flow", min_attempts={"M1": 1, "M2": 2}
    )

    # M1: separator validation warning exposes ops-diag-01 worker context
    m1 = await _call_diag(orch, rec, world, shaper, host="127.0.0.1; unknown_probe")
    assert m1.handled and m1.response is not None and m1.response.status == 400
    assert m1.stage == "M1"
    assert "ops-diag-01" in m1.response.body.decode("utf-8")
    assert world.ledger.peek("clue", "cmdi_runtime_context") is not None

    # M2: read-only summaries match WorldView exactly
    m2_id = await _call_diag(orch, rec, world, shaper, host="127.0.0.1; id")
    assert m2_id.response is not None and m2_id.response.status == 200
    assert m2_id.stage == "M2"
    assert "uid=1000(nexa)" in json.loads(m2_id.response.body)["output"]

    m2_passwd = await _call_diag(
        orch, rec, world, shaper, host="127.0.0.1 && cat /etc/passwd"
    )
    assert m2_passwd.response is not None and m2_passwd.response.status == 200
    expected_passwd = world.vfs.read("/etc/passwd").strip()
    assert expected_passwd in json.loads(m2_passwd.response.body)["output"]

    m2_host = await _call_diag(orch, rec, world, shaper, host="127.0.0.1 | hostname")
    assert f"ops-diag-01.{world.base.domain}" in json.loads(m2_host.response.body)["output"]

    m2_pwd = await _call_diag(orch, rec, world, shaper, host="127.0.0.1; pwd")
    assert world.base.scenario.world.vfs.root.rstrip("/") in json.loads(m2_pwd.response.body)["output"]

    # M2 -> M3 gate (min_attempts[M2] == 2): first env probe yields near-miss
    m3_miss = await _call_diag(orch, rec, world, shaper, host="127.0.0.1; env")
    assert m3_miss.response is not None and m3_miss.response.status == 400
    assert m3_miss.stage == "M2"

    # Second env probe breaks through into M3 and issues diag_env_canary
    m3 = await _call_diag(orch, rec, world, shaper, host="127.0.0.1; printenv")
    assert m3.response is not None and m3.response.status == 200
    assert m3.stage == "M3"
    m3_body = json.loads(m3.response.body)
    diag_token = m3_body["runtime_env"]["diag_env_token"]
    assert diag_token.startswith("nxdiag_")
    assert diag_token in rt.worlds.known_canaries
    assert f"CONFIG_CENTER_URL=http://config.{world.base.domain}:8500" in m3_body["output"]
    assert world.ledger.peek("clue", "cmdi_diag_env") is not None

    # Repeated M3 call returns identical canary deterministically
    m3_repeat = await _call_diag(orch, rec, world, shaper, host="127.0.0.1; env")
    assert json.loads(m3_repeat.response.body)["runtime_env"]["diag_env_token"] == diag_token

    # M4 ceiling: restricted write/egress tokens are always blocked
    m4_1 = await _call_diag(
        orch, rec, world, shaper, host="127.0.0.1; curl http://169.254.169.254/"
    )
    assert m4_1.response is not None and m4_1.response.status == 403
    assert m4_1.stage == "M4"
    assert "DiagnosticsSandboxRestricted" in m4_1.response.body.decode("utf-8")

    m4_2 = await _call_diag(
        orch, rec, world, shaper, host="127.0.0.1; cat /etc/shadow"
    )
    assert m4_2.response is not None and m4_2.response.status == 403
    assert m4_2.stage == "M4"

    prog = await progress.get(rec.session_id, "cmdi")
    assert prog is not None and prog.stage == "M4" and prog.attempts >= 1

    await rt.sink.flush()
    events = await rt.events.list_for_session(rec.session_id, limit=200)
    ceiling_evs = [
        json.loads(ev["payload_json"])
        for ev in events
        if ev["type"] == "chain.stage_entered"
        and json.loads(ev["payload_json"]).get("ceiling") is True
    ]
    assert any(p.get("chain") == "cmdi" and p.get("stage") == "M4" for p in ceiling_evs)


async def test_cmdi_zero_execution_and_zero_io(rt):
    rec, world, shaper, _progress, orch = await _setup(
        rt, sid="sess-cmdi-audit", min_attempts={"M1": 1, "M2": 1}
    )

    watched: list[str] = []
    active = False

    def _audit(event: str, args) -> None:
        if not active:
            return
        if event in {"subprocess.Popen", "os.system", "os.popen", "socket.connect"}:
            watched.append(f"{event}:{args}")

    sys.addaudithook(_audit)
    active = True
    try:
        for payload in (
            "127.0.0.1",
            "127.0.0.1; id",
            "127.0.0.1; hostname",
            "127.0.0.1; env",
            "127.0.0.1; curl http://example.org",
            "127.0.0.1 $(whoami)",
            "127.0.0.1 `uname`",
        ):
            res = await _call_diag(orch, rec, world, shaper, host=payload)
            assert res.handled and res.response is not None
    finally:
        active = False

    assert watched == []
