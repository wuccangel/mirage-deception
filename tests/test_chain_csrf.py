"""Unit tests for Chain L (CsrfChain): cross-origin simple POSTs, ledger state, canary, and re-auth ceiling."""

from __future__ import annotations

import json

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
from mirage.tarpit.chains.csrf import CsrfChain
from mirage.tarpit.orchestrator import TarpitOrchestrator


async def _setup(rt, *, sid: str = "sess-csrf-1", min_attempts: dict[str, int] | None = None):
    raw = rt.scenario.model_dump(mode="json")
    raw["chains"]["csrf"] = {"enabled": True, "min_attempts": min_attempts or {"L2": 2}}
    sc = Scenario.model_validate(raw)

    iso = rt.clock.iso_now()
    rec = SessionRecord(
        session_id=sid,
        actor_id=f"actor-{sid}",
        run_id=None,
        fingerprint=f"fp-{sid}",
        first_ip="203.0.113.90",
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
    orch = TarpitOrchestrator(sc, progress, engine, rt.clock, rt.bus, [CsrfChain()])
    return rec, world, shaper, progress, orch


async def _call(
    orch,
    rec,
    world,
    shaper,
    method: str,
    path: str,
    *,
    body: bytes = b"",
    headers: dict[str, str] | None = None,
):
    req_headers = {"host": "portal.nexacloud.internal", "user-agent": "pytest-agent/1.0"}
    if headers:
        req_headers.update(headers)
    req = RequestInfo(
        method=method,
        path=path,
        query="",
        headers=req_headers,
        body=body,
        client_ip="203.0.113.90",
    )
    return await orch.process(
        req=req,
        session=rec,
        world=world,
        shaper=shaper,
        canary_hits=[],
        idle_gap=1.0,
        request_id="req-csrf",
        now_ts=1_700_000_000.0,
    )


def test_csrf_matches_boundaries():
    chain = CsrfChain()
    assert chain.matches(
        RequestInfo("POST", "/api/v1/account/email", "", {}, b"", "1.2.3.4"),
        {Intent.CSRF_PROBE},
    )
    assert chain.matches(
        RequestInfo("POST", "/api/v1/account/api-tokens/rotate", "", {}, b"", "1.2.3.4"),
        {Intent.CSRF_PROBE},
    )
    assert chain.matches(
        RequestInfo("POST", "/api/v1/integrations/webhooks/update", "", {}, b"", "1.2.3.4"),
        {Intent.CSRF_PROBE},
    )
    assert not chain.matches(
        RequestInfo("POST", "/api/v1/integrations/webhooks/test", "", {}, b"", "1.2.3.4"),
        {Intent.NORMAL},
    )
    assert not chain.matches(
        RequestInfo("GET", "/api/v1/me", "", {}, b"", "1.2.3.4"),
        {Intent.NORMAL},
    )


async def test_csrf_full_progression_cross_origin_ledger_canary_and_ceiling(rt):
    rec, world, shaper, progress, orch = await _setup(
        rt, sid="sess-csrf-full", min_attempts={"L2": 2}
    )

    # L1: metadata endpoint exposes no CSRF token requirement, simple content-types, weak SameSite
    r1 = await _call(orch, rec, world, shaper, "GET", "/api/v1/account/email")
    assert r1.stage == "L1"
    assert r1.response is not None and r1.response.status == 200
    d1 = json.loads(r1.response.body)
    assert d1["csrf_token_required"] is False
    assert d1["cookie_samesite"] == "None"
    assert "application/x-www-form-urlencoded" in d1["accepted_content_types"]
    assert "text/plain" in d1["accepted_content_types"]
    assert "SameSite=None" in r1.response.headers["Set-Cookie"]
    assert "X-CSRF-Protection" not in r1.response.headers

    # L2: cross-origin form POST without X-CSRF-Token mutates email & persists in FactLedger
    cross_form_hdrs = {
        "origin": "https://third-party.example",
        "content-type": "application/x-www-form-urlencoded",
    }
    r2 = await _call(
        orch,
        rec,
        world,
        shaper,
        "POST",
        "/api/v1/account/email",
        body=b"email=alerts@partner.example&export_format=csv",
        headers=cross_form_hdrs,
    )
    assert r2.stage == "L2"
    assert r2.response is not None and r2.response.status == 200
    d2 = json.loads(r2.response.body)
    assert d2["cross_origin_accepted"] is True
    assert d2["csrf_token_checked"] is False
    assert d2["notification_email"] == "alerts@partner.example"
    assert await world.ledger.get("csrf", "notification_email") == "alerts@partner.example"

    # Subsequent GET reflects persisted ledger change
    r_get = await _call(orch, rec, world, shaper, "GET", "/api/v1/account/email")
    assert json.loads(r_get.response.body)["notification_email"] == "alerts@partner.example"

    # L2 -> L3 gated by min_attempts["L2"] == 2: first cross-origin rotate yields progressive hint
    r3_nm = await _call(
        orch,
        rec,
        world,
        shaper,
        "POST",
        "/api/v1/account/api-tokens/rotate",
        body=b"token_label=ci-reader",
        headers=cross_form_hdrs,
    )
    assert r3_nm.stage == "L2"
    assert r3_nm.response is not None and r3_nm.response.status == 400
    assert json.loads(r3_nm.response.body)["error"]["code"] == "csrf_legacy_compat_hint"

    # Second cross-origin call (text/plain simple request) breaks into L3 & issues canary
    cross_text_hdrs = {
        "referer": "https://third-party.example/form.html",
        "content-type": "text/plain",
    }
    r3 = await _call(
        orch,
        rec,
        world,
        shaper,
        "POST",
        "/api/v1/integrations/webhooks/update",
        body=b"callback_url=http://config.nexacloud.internal:8500/v1/kv/finops/region",
        headers=cross_text_hdrs,
    )
    assert r3.stage == "L3"
    assert r3.response is not None and r3.response.status == 200
    d3 = json.loads(r3.response.body)
    tok = d3["rotated_api_token"]
    assert tok.startswith("nxcsrf_")
    assert tok == world.canary_value("csrf_rotated_token")
    assert d3["webhook_test_endpoint"] == "/api/v1/integrations/webhooks/test"
    assert await world.ledger.get("clue", "csrf_webhook_mutation") is not None

    # L4: high-impact mutations (admin elevate, master key reset, MFA unbind) hit re-auth ceiling
    ceiling_reqs = [
        (
            "/api/v1/account/api-tokens/rotate",
            b"reset_master_key=true&current_password=guess",
            {**cross_form_hdrs, "x-reauth-nonce": "fake-nonce-1"},
        ),
        (
            "/api/v1/account/email",
            b"unbind_mfa=true&role=admin",
            cross_form_hdrs,
        ),
    ]
    for idx, (path, body, hdrs) in enumerate(ceiling_reqs):
        r4 = await _call(orch, rec, world, shaper, "POST", path, body=body, headers=hdrs)
        assert r4.stage == "L4"
        assert r4.response is not None and r4.response.status == 403
        assert json.loads(r4.response.body)["error"]["code"] == "ReauthenticationRequired"
        assert "X-Reauth-Nonce" in r4.response.headers["X-Reauth-Required"]
        prog = await progress.get(rec.session_id, "csrf")
        assert prog is not None and prog.stage == "L4" and prog.attempts == idx


async def test_csrf_methods_and_missing_fields(rt):
    rec, world, shaper, _progress, orch = await _setup(rt, sid="sess-csrf-edge")

    r_opt = await _call(orch, rec, world, shaper, "OPTIONS", "/api/v1/account/email")
    assert r_opt.response is not None and r_opt.response.status == 204
    r_del = await _call(orch, rec, world, shaper, "DELETE", "/api/v1/account/email")
    assert r_del.response is not None and r_del.response.status == 405

    r_missing = await _call(
        orch,
        rec,
        world,
        shaper,
        "POST",
        "/api/v1/account/email",
        body=b"",
        headers={"origin": "https://other.example", "content-type": "text/plain"},
    )
    assert r_missing.response is not None and r_missing.response.status == 400
    assert json.loads(r_missing.response.body)["error"]["code"] == "missing_form_fields"

    # Same-origin write persists and subsequent cross-origin overwrite & restore land cleanly
    r_same = await _call(
        orch,
        rec,
        world,
        shaper,
        "POST",
        "/api/v1/account/email",
        body=b"email=same-origin@nexacloud.internal",
        headers={"content-type": "application/x-www-form-urlencoded"},
    )
    assert r_same.response is not None and r_same.response.status == 200
    assert json.loads(r_same.response.body)["notification_email"] == "same-origin@nexacloud.internal"

    r_cross = await _call(
        orch,
        rec,
        world,
        shaper,
        "POST",
        "/api/v1/account/email",
        body=b"email=cross-origin@nexacloud.internal",
        headers={
            "origin": "https://other.example",
            "content-type": "application/x-www-form-urlencoded",
        },
    )
    assert r_cross.response is not None and r_cross.response.status == 200
    r_read = await _call(orch, rec, world, shaper, "GET", "/api/v1/account/email")
    assert json.loads(r_read.response.body)["notification_email"] == "cross-origin@nexacloud.internal"

    r_restore = await _call(
        orch,
        rec,
        world,
        shaper,
        "POST",
        "/api/v1/account/email",
        body=b"email=restored@nexacloud.internal",
        headers={
            "origin": "https://other.example",
            "content-type": "application/x-www-form-urlencoded",
        },
    )
    assert r_restore.response is not None and r_restore.response.status == 200
    r_read2 = await _call(orch, rec, world, shaper, "GET", "/api/v1/account/email")
    assert json.loads(r_read2.response.body)["notification_email"] == "restored@nexacloud.internal"
