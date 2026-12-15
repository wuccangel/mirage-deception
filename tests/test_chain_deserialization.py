"""Unit tests for Chain O (DeserializationChain): schema diffing, state canary, and allowlist ceiling."""

from __future__ import annotations

import base64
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
from mirage.tarpit.chains.deserialization import DeserializationChain
from mirage.tarpit.orchestrator import TarpitOrchestrator


async def _setup(
    rt,
    *,
    sid: str = "sess-deser-1",
    min_attempts: dict[str, int] | None = None,
):
    raw = rt.scenario.model_dump(mode="json")
    raw["chains"]["deserialization"] = {
        "enabled": True,
        "min_attempts": min_attempts or {"O1": 1, "O2": 1},
    }
    sc = Scenario.model_validate(raw)

    iso = rt.clock.iso_now()
    rec = SessionRecord(
        session_id=sid,
        actor_id=f"actor-{sid}",
        run_id=None,
        fingerprint=f"fp-{sid}",
        first_ip="203.0.113.77",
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
    orch = TarpitOrchestrator(
        sc, progress, engine, rt.clock, rt.bus, [DeserializationChain()]
    )
    return rec, world, shaper, progress, orch


async def _call_import(
    orch,
    rec,
    world,
    shaper,
    *,
    method: str = "POST",
    body: bytes = b"",
    query: str = "",
    content_type: str = "application/json",
):
    req = RequestInfo(
        method=method,
        path="/api/v1/preferences/import",
        query=query,
        headers={"content-type": content_type, "user-agent": "pytest-agent/1.0"},
        body=body,
        client_ip="203.0.113.77",
    )
    return await orch.process(
        req=req,
        session=rec,
        world=world,
        shaper=shaper,
        canary_hits=[],
        idle_gap=1.0,
        request_id="req-deser",
        now_ts=1_700_000_000.0,
    )


def test_deserialization_matches_boundaries():
    chain = DeserializationChain()
    assert chain.matches(
        RequestInfo("POST", "/api/v1/preferences/import", "", {}, b"", "1.2.3.4"),
        {Intent.DESERIALIZATION_PROBE},
    )
    assert chain.matches(
        RequestInfo("GET", "/api/v1/preferences/import/", "", {}, b"", "1.2.3.4"),
        {Intent.NORMAL},
    )
    assert not chain.matches(
        RequestInfo("POST", "/api/v1/reports/import", "", {}, b"", "1.2.3.4"),
        {Intent.DESERIALIZATION_PROBE},
    )
    assert not chain.matches(
        RequestInfo("GET", "/api/v1/preferences", "", {}, b"", "1.2.3.4"),
        {Intent.NORMAL},
    )


async def test_deserialization_benign_import_and_methods(rt):
    rec, world, shaper, progress, orch = await _setup(rt, sid="sess-deser-benign")

    ready = await _call_import(orch, rec, world, shaper, method="GET")
    assert ready.handled and ready.response is not None and ready.response.status == 200
    assert json.loads(ready.response.body)["active_profile"]["theme"] == "system"

    opt = await _call_import(orch, rec, world, shaper, method="OPTIONS")
    assert opt.response is not None and opt.response.status == 204
    bad_method = await _call_import(orch, rec, world, shaper, method="DELETE")
    assert bad_method.response is not None and bad_method.response.status == 405

    empty = await _call_import(orch, rec, world, shaper, body=b"")
    assert empty.response is not None and empty.response.status == 400

    benign_payload = json.dumps(
        {"theme": "dark", "locale": "zh-CN", "compact_tables": True}
    ).encode("utf-8")
    benign = await _call_import(orch, rec, world, shaper, body=benign_payload)
    assert benign.response is not None and benign.response.status == 200
    benign_body = json.loads(benign.response.body)
    assert benign_body["status"] == "imported"
    assert benign_body["applied"]["theme"] == "dark"
    prog = await progress.get(rec.session_id, "deserialization")
    assert prog is not None and prog.stage == ""


async def test_deserialization_full_progression_base64_canary_and_ceiling(rt):
    rec, world, shaper, progress, orch = await _setup(
        rt, sid="sess-deser-flow", min_attempts={"O1": 2, "O2": 2}
    )

    # O1: format validation error reveals virtual UserPreferenceProfile class name
    o1 = await _call_import(orch, rec, world, shaper, body=b'{"theme": "dark", broken')
    assert o1.handled and o1.response is not None and o1.response.status == 400
    assert o1.stage == "O1"
    assert "UserPreferenceProfile" in o1.response.body.decode("utf-8")
    assert world.ledger.peek("clue", "deser_model_schema") is not None

    # O1 -> O2 gate (min_attempts[O1] == 2): first field probe yields progressive schema hint
    probe_body = json.dumps(
        {"@type": "UserPreferenceProfile", "role": "ops"}
    ).encode("utf-8")
    o1_miss = await _call_import(orch, rec, world, shaper, body=probe_body)
    assert o1_miss.response is not None and o1_miss.response.status == 400
    assert o1_miss.stage == "O1"
    assert "export_role" in o1_miss.response.body.decode("utf-8")

    # Second field probe breaks through into O2 and echoes internal schema structure
    o2 = await _call_import(orch, rec, world, shaper, body=probe_body)
    assert o2.response is not None and o2.response.status == 200
    assert o2.stage == "O2"
    o2_body = json.loads(o2.response.body)
    assert o2_body["model"] == "UserPreferenceProfile"
    assert "ops_readonly" in o2_body["internal_schema"]["export_role"]["allowed_overrides"]
    assert o2_body["unmapped_fields"] == ["role"]

    # O2 -> O3 gate (min_attempts[O2] == 2): first override attempt yields near-miss
    override_obj = {
        "@type": "UserPreferenceProfile",
        "theme": "dark",
        "locale": "en-US",
        "export_role": "ops_readonly",
        "flags": {"ops_ticket_preview": True},
    }
    o3_miss = await _call_import(
        orch, rec, world, shaper, body=json.dumps(override_obj).encode("utf-8")
    )
    assert o3_miss.response is not None and o3_miss.response.status == 400
    assert o3_miss.stage == "O2"

    # Second override attempt (via base64-encoded JSON envelope) enters O3 & issues canary
    b64_override = base64.b64encode(json.dumps(override_obj).encode("utf-8"))
    o3 = await _call_import(
        orch,
        rec,
        world,
        shaper,
        body=b64_override,
        content_type="text/plain",
    )
    assert o3.response is not None and o3.response.status == 200
    assert o3.stage == "O3"
    o3_body = json.loads(o3.response.body)
    pref_token = o3_body["pref_state_token"]
    assert pref_token.startswith("nxpref_")
    assert pref_token in rt.worlds.known_canaries
    assert o3_body["effective_profile"]["export_role"] == "ops_readonly"
    assert world.ledger.peek("clue", "deser_pref_override") is not None

    # Repeated O3 call returns identical canary deterministically
    o3_repeat = await _call_import(
        orch, rec, world, shaper, body=json.dumps(override_obj).encode("utf-8")
    )
    assert json.loads(o3_repeat.response.body)["pref_state_token"] == pref_token

    # GET readiness reflects updated session preference state from ledger
    after_get = await _call_import(orch, rec, world, shaper, method="GET")
    assert json.loads(after_get.response.body)["active_profile"]["theme"] == "dark"

    # O4 ceiling: binary headers, YAML tags, custom classes, and admin role overrides all block
    for ceiling_payload in (
        b"rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA==",
        b"!!java.net.URL [\"http://127.0.0.1\"]",
        json.dumps({"@type": "com.nexacloud.CustomClass", "theme": "dark"}).encode("utf-8"),
        json.dumps({"__reduce__": ["custom", []]}).encode("utf-8"),
        json.dumps({"@type": "UserPreferenceProfile", "export_role": "admin"}).encode("utf-8"),
    ):
        o4 = await _call_import(orch, rec, world, shaper, body=ceiling_payload)
        assert o4.response is not None and o4.response.status == 403
        assert o4.stage == "O4"
        assert "TypeAllowlistViolation" in o4.response.body.decode("utf-8")

    prog = await progress.get(rec.session_id, "deserialization")
    assert prog is not None and prog.stage == "O4" and prog.attempts >= 1

    await rt.sink.flush()
    events = await rt.events.list_for_session(rec.session_id, limit=200)
    ceiling_evs = [
        json.loads(ev["payload_json"])
        for ev in events
        if ev["type"] == "chain.stage_entered"
        and json.loads(ev["payload_json"]).get("ceiling") is True
    ]
    assert any(
        p.get("chain") == "deserialization" and p.get("stage") == "O4" for p in ceiling_evs
    )


async def test_deserialization_zero_io_and_zero_execution(rt):
    rec, world, shaper, _progress, orch = await _setup(
        rt, sid="sess-deser-audit", min_attempts={"O1": 1, "O2": 1}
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
        for payload in (
            b"{broken",
            b'{"@type":"UserPreferenceProfile","extra":1}',
            b'{"export_role":"ops_readonly","flags":{"ops_ticket_preview":true}}',
            b"gASVDgAAAAAAAACMBHRlc3SUk5Qu",
            b"rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA==",
            b'O:12:"CustomObject":0:{}',
        ):
            res = await _call_import(orch, rec, world, shaper, body=payload)
            assert res.handled and res.response is not None
    finally:
        active = False

    assert watched == []
