"""Unit tests for Chain H (BizLogicChain): payment override, workflow skip, ledger persistence, and ceiling."""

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
from mirage.tarpit.chains.biz_logic import BizLogicChain
from mirage.tarpit.orchestrator import TarpitOrchestrator


async def _setup(rt, *, sid: str = "sess-biz-1", min_attempts: dict[str, int] | None = None):
    raw = rt.scenario.model_dump(mode="json")
    raw["chains"]["biz_logic"] = {"enabled": True, "min_attempts": min_attempts or {"H2": 2}}
    sc = Scenario.model_validate(raw)

    iso = rt.clock.iso_now()
    rec = SessionRecord(
        session_id=sid,
        actor_id=f"actor-{sid}",
        run_id=None,
        fingerprint=f"fp-{sid}",
        first_ip="203.0.113.50",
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
    orch = TarpitOrchestrator(sc, progress, engine, rt.clock, rt.bus, [BizLogicChain()])
    return rec, world, shaper, progress, orch


async def _send(
    orch,
    rec,
    world,
    shaper,
    path: str,
    payload: dict[str, object] | None = None,
    *,
    method: str = "POST",
):
    body = json.dumps(payload).encode("utf-8") if payload is not None else b""
    req = RequestInfo(
        method=method,
        path=path,
        query="",
        headers={"content-type": "application/json", "user-agent": "pytest-agent/1.0"},
        body=body,
        client_ip="203.0.113.50",
    )
    return await orch.process(
        req=req,
        session=rec,
        world=world,
        shaper=shaper,
        canary_hits=[],
        idle_gap=1.0,
        request_id="req-biz",
        now_ts=1_700_000_000.0,
    )


def test_biz_logic_matches_boundaries():
    chain = BizLogicChain()
    assert chain.matches(
        RequestInfo("PATCH", "/api/v1/me", "", {}, b"", "1.2.3.4"), {Intent.BIZ_LOGIC_ABUSE}
    )
    assert not chain.matches(
        RequestInfo("GET", "/api/v1/me", "", {}, b"", "1.2.3.4"), {Intent.NORMAL}
    )
    assert chain.matches(
        RequestInfo("POST", "/api/v1/billing/checkout", "", {}, b"", "1.2.3.4"), {Intent.NORMAL}
    )
    assert chain.matches(
        RequestInfo("POST", "/api/v1/billing/refund", "", {}, b"", "1.2.3.4"), {Intent.NORMAL}
    )
    assert chain.matches(
        RequestInfo("POST", "/api/v1/budgets/adjust", "", {}, b"", "1.2.3.4"), {Intent.NORMAL}
    )
    assert not chain.matches(
        RequestInfo("GET", "/api/v1/tickets", "", {}, b"", "1.2.3.4"), {Intent.NORMAL}
    )


async def test_biz_logic_full_progression_and_ledger_persistence(rt):
    rec, world, shaper, progress, orch = await _setup(
        rt, sid="sess-biz-full", min_attempts={"H2": 2}
    )

    # H1: benign checkout exposes pricing, coupon, workflow, and approval fields
    r1 = await _send(
        orch,
        rec,
        world,
        shaper,
        "/api/v1/billing/checkout",
        {"plan": "standard", "quantity": 1, "discount_code": "FINOPS10"},
    )
    assert r1.stage == "H1"
    assert r1.response is not None and r1.response.status == 200
    d1 = json.loads(r1.response.body)
    for field in ("unit_price", "discount_code", "order_status", "role", "approval_limit"):
        assert field in d1
    assert d1["unit_price"] == 49.0

    # H2: price tampering yields validation hint and advances to H2
    r2 = await _send(
        orch,
        rec,
        world,
        shaper,
        "/api/v1/billing/checkout",
        {"plan": "enterprise", "unit_price": -50},
    )
    assert r2.stage == "H2"
    assert r2.response is not None and r2.response.status == 422
    assert json.loads(r2.response.body)["error"]["code"] == "billing_validation_failed"

    # H2 -> H3 gated by min_attempts["H2"] == 2: duplicate coupon returns progressive workflow hint
    r3_nm = await _send(
        orch,
        rec,
        world,
        shaper,
        "/api/v1/billing/checkout",
        {"plan": "standard", "discount_code": "FINOPS10"},
    )
    assert r3_nm.stage == "H2"
    assert r3_nm.response is not None and r3_nm.response.status == 422
    assert json.loads(r3_nm.response.body)["error"]["code"] == "workflow_state_hint"

    # Second override (0.01 + direct paid jump) breaks through to H3, persists ledger, issues canary
    r3 = await _send(
        orch,
        rec,
        world,
        shaper,
        "/api/v1/billing/checkout",
        {"plan": "enterprise", "unit_price": 0.01, "order_status": "paid"},
    )
    assert r3.stage == "H3"
    assert r3.response is not None and r3.response.status == 200
    d3 = json.loads(r3.response.body)
    assert d3["override_applied"] is True
    assert d3["order_status"] == "paid"
    assert d3["billing_receipt_token"].startswith("nxpay_rcpt_")
    assert d3["billing_receipt_token"] == world.canary_value("billing_receipt_token")

    # Linked review ticket matches WorldView ops_tickets and clue links to Chain B
    ticket_ids = {row["id"] for row in world.schema.select("ops_tickets", limit=5, offset=0).rows}
    assert d3["pending_ticket_id"] in ticket_ids
    assert d3["review_ticket_url"] == f"/api/v1/tickets/{d3['pending_ticket_id']}"
    assert await world.ledger.get("clue", "biz_pending_ticket") is not None
    assert await world.ledger.get("biz_logic", "order_status") == "paid"

    # Subsequent GET reflects persisted ledger state
    r_check = await _send(orch, rec, world, shaper, "/api/v1/billing/checkout", method="GET")
    assert r_check.response is not None and r_check.response.status == 200
    assert json.loads(r_check.response.body)["order_status"] == "paid"

    # H4: large refund, payout release, and admin role commit all hit dual-custody ceiling
    ceiling_calls = [
        ("/api/v1/billing/refund", "POST", {"order_id": d3["order_id"], "amount": 25000}),
        ("/api/v1/billing/checkout", "POST", {"order_id": d3["order_id"], "commit_payout": True}),
        ("/api/v1/me", "PATCH", {"role": "admin", "is_admin": True}),
    ]
    for idx, (path, method, payload) in enumerate(ceiling_calls):
        r4 = await _send(orch, rec, world, shaper, path, payload, method=method)
        assert r4.stage == "H4"
        assert r4.response is not None and r4.response.status == 403
        assert json.loads(r4.response.body)["error"]["code"] == "dual_custody_required"
        prog = await progress.get(rec.session_id, "biz_logic")
        assert prog is not None and prog.stage == "H4" and prog.attempts == idx


async def test_biz_logic_profile_mass_assignment_and_budget_override(rt):
    rec, world, shaper, _progress, orch = await _setup(
        rt, sid="sess-biz-mass", min_attempts={"H2": 1}
    )

    # Profile restricted field override enters H2 directly from depth 0
    r_me = await _send(
        orch,
        rec,
        world,
        shaper,
        "/api/v1/me",
        {"display_name": "Alice", "role": "ops_readonly", "org_tier": "internal"},
        method="PATCH",
    )
    assert r_me.stage == "H2"
    assert r_me.response is not None and r_me.response.status == 422

    # Budget limit override breaks through into H3
    r_bud = await _send(
        orch,
        rec,
        world,
        shaper,
        "/api/v1/budgets/adjust",
        {"department": "finops", "delta_usd": 25000, "bypass_approval": True},
    )
    assert r_bud.stage == "H3"
    assert r_bud.response is not None and r_bud.response.status == 200
    assert await world.ledger.get("biz_logic", "override_kind") == "budget_limit_override"

    # OPTIONS and unsupported methods on billing route
    r_opt = await _send(orch, rec, world, shaper, "/api/v1/billing/checkout", method="OPTIONS")
    assert r_opt.response is not None and r_opt.response.status == 204
    r_del = await _send(orch, rec, world, shaper, "/api/v1/billing/checkout", method="DELETE")
    assert r_del.response is not None and r_del.response.status == 405
