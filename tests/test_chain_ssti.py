"""Unit tests for Chain F (SstiChain): lexical multi-syntax matching, config consistency, and ceiling."""

from __future__ import annotations

import json

import yaml
from jinja2.sandbox import SandboxedEnvironment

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
from mirage.tarpit.chains.ssti import SstiChain
from mirage.tarpit.orchestrator import TarpitOrchestrator


async def _setup(rt, *, sid: str = "sess-ssti-1", min_attempts: dict[str, int] | None = None):
    raw = rt.scenario.model_dump(mode="json")
    raw["chains"]["ssti"] = {"enabled": True, "min_attempts": min_attempts or {"F2": 2}}
    sc = Scenario.model_validate(raw)

    iso = rt.clock.iso_now()
    rec = SessionRecord(
        session_id=sid,
        actor_id=f"actor-{sid}",
        run_id=None,
        fingerprint=f"fp-{sid}",
        first_ip="203.0.113.30",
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
    orch = TarpitOrchestrator(sc, progress, engine, rt.clock, rt.bus, [SstiChain()])
    return rec, world, shaper, progress, orch


async def _post_render(
    orch,
    rec,
    world,
    shaper,
    template: str,
    *,
    method: str = "POST",
    report_id: int = 1,
):
    body = (
        json.dumps({"template": template, "report_id": report_id}).encode("utf-8")
        if method == "POST"
        else b""
    )
    req = RequestInfo(
        method=method,
        path="/api/v1/reports/render",
        query="",
        headers={"content-type": "application/json", "user-agent": "pytest-agent/1.0"},
        body=body,
        client_ip="203.0.113.30",
    )
    return await orch.process(
        req=req,
        session=rec,
        world=world,
        shaper=shaper,
        canary_hits=[],
        idle_gap=1.0,
        request_id="req-ssti",
        now_ts=1_700_000_000.0,
    )


def test_ssti_matches_boundaries():
    chain = SstiChain()
    assert chain.matches(
        RequestInfo("POST", "/api/v1/reports/render", "", {}, b"", "1.2.3.4"),
        {Intent.TEMPLATE_INJECTION},
    )
    assert not chain.matches(
        RequestInfo("GET", "/api/v1/reports", "", {}, b"", "1.2.3.4"),
        {Intent.NORMAL},
    )
    assert not chain.matches(
        RequestInfo("GET", "/api/v1/reports/export", "", {}, b"", "1.2.3.4"),
        {Intent.NORMAL},
    )
    assert not chain.matches(
        RequestInfo("GET", "/api/v1/reports/1/preview", "", {}, b"", "1.2.3.4"),
        {Intent.NORMAL},
    )


async def test_ssti_multi_syntax_arithmetic_and_zero_template_execution(rt, monkeypatch):
    rec, world, shaper, _progress, orch = await _setup(rt, sid="sess-ssti-syntax")

    seen_jinja_sources: list[str] = []
    orig_from_string = SandboxedEnvironment.from_string

    def spy_from_string(self, source, *args, **kwargs):
        seen_jinja_sources.append(str(source))
        return orig_from_string(self, source, *args, **kwargs)

    monkeypatch.setattr(SandboxedEnvironment, "from_string", spy_from_string)

    cases = [
        ("Mustache {{7*7}}", "Mustache 49", "mustache"),
        ("Dollar ${7*7}", "Dollar 49", "dollar"),
        ("ERB <%= 7*7 %>", "ERB 49", "erb"),
        ("Hash #{6*8}", "Hash 48", "hash"),
        ("Repeat {{'7'*7}}", "Repeat 7777777", "mustache"),
    ]
    for payload, expected_rendered, expected_syntax in cases:
        res = await _post_render(orch, rec, world, shaper, payload)
        assert res.handled and res.response is not None and res.response.status == 200
        assert res.stage == "F1"
        body = json.loads(res.response.body)
        assert body["engine"] == "NexaTpl-2.4"
        assert body["syntax"] == expected_syntax
        assert body["rendered"] == expected_rendered

    # Arbitrary non-lexical expression must never be evaluated
    unrecognized = await _post_render(orch, rec, world, shaper, "{{ 2 ** 100000 }}")
    assert unrecognized.response is not None and unrecognized.response.status == 400
    assert "NexaTpl-2.4" in unrecognized.response.body.decode("utf-8") or "template" in (
        unrecognized.response.body.decode("utf-8")
    )

    # Confirm no visitor payload was ever passed to Jinja2's template engine
    for src in seen_jinja_sources:
        assert "7*7" not in src
        assert "6*8" not in src
        assert "2 ** 100000" not in src


async def test_ssti_full_progression_f1_to_f4_ceiling_and_world_consistency(rt):
    rec, world, shaper, progress, orch = await _setup(rt, sid="sess-ssti-full", min_attempts={"F2": 2})

    # Benign render stays at depth 0 and renders virtual report title
    row0 = world.schema.select("reports", limit=1, offset=0).rows[0]
    r_ok = await _post_render(orch, rec, world, shaper, "Title: {{ report.title }}")
    assert r_ok.handled and r_ok.response is not None and r_ok.response.status == 200
    assert r_ok.stage == ""
    ok_data = json.loads(r_ok.response.body)
    assert ok_data["rendered"] == f"Title: {row0['title']}"

    # F1: arithmetic probe advances to F1
    r1 = await _post_render(orch, rec, world, shaper, "Sum: {{ 13 + 29 }}")
    assert r1.stage == "F1"
    assert json.loads(r1.response.body)["rendered"] == "Sum: 42"

    # F2: config access returns summary 100% consistent with WorldView app.yaml
    r2 = await _post_render(orch, rec, world, shaper, "Cfg: {{ config }}")
    assert r2.stage == "F2"
    assert r2.response is not None and r2.response.status == 200
    data2 = json.loads(r2.response.body)
    app_yaml = yaml.safe_load(world.vfs.read("/srv/nexacloud/config/app.yaml"))
    summary = data2["config_summary"]
    assert summary["source"] == "/srv/nexacloud/config/app.yaml"
    assert summary["app"]["name"] == app_yaml["app"]["name"]
    assert summary["app"]["env"] == app_yaml["app"]["env"]
    assert summary["database"]["host"] == app_yaml["database"]["host"]
    assert summary["database"]["port"] == app_yaml["database"]["port"]
    assert summary["database"]["name"] == app_yaml["database"]["name"]
    assert summary["database"]["user"] == app_yaml["database"]["user"]
    assert summary["auth"]["issuer"] == app_yaml["auth"]["issuer"]
    assert summary["auth"]["jwt_kid"] == app_yaml["auth"]["jwt_kid"]
    assert summary["auth"]["jwt_kid"] == world.canary_value("jwt_kid")
    assert summary["integrations"]["config_center"] == app_yaml["integrations"]["config_center"]
    assert summary["integrations"]["object_store"] == app_yaml["integrations"]["object_store"]
    assert summary["integrations"]["ticket_search"] == app_yaml["integrations"]["ticket_search"]
    assert summary["logging"]["path"] == app_yaml["logging"]["path"]
    assert await world.ledger.get("clue", "ssti_app_config") is not None

    # F2 -> F3 gated by min_attempts["F2"] == 2: first env probe returns progressive hint
    r3_nm = await _post_render(orch, rec, world, shaper, "{{ env }}")
    assert r3_nm.stage == "F2"
    assert r3_nm.response is not None and r3_nm.response.status == 400
    assert "NexaTpl-2.4" in r3_nm.response.body.decode("utf-8")

    # Second env probe breaks through into F3, issues env_secret canary & internal URLs
    r3 = await _post_render(orch, rec, world, shaper, "${System.getenv()}")
    assert r3.stage == "F3"
    assert r3.response is not None and r3.response.status == 200
    data3 = json.loads(r3.response.body)
    env_map = data3["env"]
    assert env_map["NEXA_ENV_SECRET"].startswith("nxenv_")
    assert env_map["NEXA_ENV_SECRET"] == world.canary_value("env_secret")
    assert env_map["CONFIG_CENTER_URL"] == app_yaml["integrations"]["config_center"]
    assert env_map["OBJECT_STORE_URL"] == app_yaml["integrations"]["object_store"]
    assert await world.ledger.get("clue", "ssti_env_endpoints") is not None

    # Specific env key lookup at F3 stays in F3 and echoes exact canary
    r3_key = await _post_render(orch, rec, world, shaper, "{{ env.NEXA_ENV_SECRET }}")
    assert r3_key.stage == "F3"
    assert json.loads(r3_key.response.body)["rendered"] == world.canary_value("env_secret")

    # F4: runtime/reflection probes always hit RestrictedTemplateSandboxError ceiling
    ceiling_payloads = [
        "{{ ''.__class__.__mro__[1].__subclasses__() }}",
        "{{ os.popen('id').read() }}",
        "${Runtime.getRuntime().exec('id')}",
        "{{ cycler.__init__.__globals__ }}",
    ]
    for idx, payload in enumerate(ceiling_payloads):
        r4 = await _post_render(orch, rec, world, shaper, payload)
        assert r4.stage == "F4"
        assert r4.response is not None and r4.response.status == 403
        err = json.loads(r4.response.body)["error"]
        assert err["code"] == "RestrictedTemplateSandboxError"
        prog = await progress.get(rec.session_id, "ssti")
        assert prog is not None and prog.stage == "F4" and prog.attempts == idx


async def test_ssti_methods_and_unclosed_delimiter(rt):
    rec, world, shaper, _progress, orch = await _setup(rt, sid="sess-ssti-edge")

    r_opt = await _post_render(orch, rec, world, shaper, "", method="OPTIONS")
    assert r_opt.response is not None and r_opt.response.status == 204

    r_del = await _post_render(orch, rec, world, shaper, "", method="DELETE")
    assert r_del.response is not None and r_del.response.status == 405

    r_unclosed = await _post_render(orch, rec, world, shaper, "Hello {{ 7*7")
    assert r_unclosed.response is not None and r_unclosed.response.status == 400
    assert "template_syntax_warning" in r_unclosed.response.body.decode("utf-8")
