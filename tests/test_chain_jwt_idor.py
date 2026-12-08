"""Unit tests for Chain B (JwtIdorChain): auth, B1..B4 progression, semi-accept clue gate, ceiling."""

from __future__ import annotations

import base64
import json

from mirage.core.http import RequestInfo
from mirage.core.shaping import Shaper
from mirage.core.types import EngagementState, Intent, Role
from mirage.engine.cache import ResponseCache
from mirage.engine.consistency import ConsistencyGuard
from mirage.engine.pipeline import ResponseEngine
from mirage.engine.tier1_templates import TemplateRenderer
from mirage.engine.tier3_llm import Tier3LLMClient
from mirage.storage.repos import ChainProgressRepo, LLMCacheRepo, SessionRecord
from mirage.tarpit.chains.jwt_idor import JwtIdorChain
from mirage.tarpit.orchestrator import TarpitOrchestrator
from mirage.world.fsm import Trigger

_NOW = 1_700_000_000.0


def _b64url(obj: dict) -> str:
    raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _forged_jwt(header: dict, payload: dict, sig: str = "") -> str:
    return f"{_b64url(header)}.{_b64url(payload)}.{sig}"


async def _make_session_and_orchestrator(rt, sid: str = "sess-jwt-1"):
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
    shaper = Shaper(rt.scenario.persona.server_header, rt.clock)
    cache = ResponseCache(LLMCacheRepo(rt.db), rt.clock)
    llm = Tier3LLMClient(rt.settings, rt.clock, rt.bus)
    engine = ResponseEngine(
        TemplateRenderer(), ConsistencyGuard(), cache, llm, rt.clock, rt.bus
    )
    progress = ChainProgressRepo(rt.db)
    orch = TarpitOrchestrator(
        rt.scenario, progress, engine, rt.clock, rt.bus, [JwtIdorChain()]
    )
    viewer = world.base.first_user_with_role("viewer")
    assert viewer is not None
    viewer_jwt = world.iam.issue_token(
        viewer.username, viewer.id, Role.VIEWER, ttl_seconds=3600, now=_NOW
    )
    return rec, world, shaper, progress, orch, viewer_jwt


async def _call(
    orch: TarpitOrchestrator,
    rec: SessionRecord,
    world,
    shaper: Shaper,
    *,
    method: str = "GET",
    path: str = "/api/v1/tickets/1",
    query: str = "",
    headers: dict[str, str] | None = None,
    req_id: str = "req-jwt",
    now_ts: float = _NOW,
):
    hdrs = {"user-agent": "pytest-agent/1.0"}
    if headers:
        hdrs.update(headers)
    req = RequestInfo(
        method=method,
        path=path,
        query=query,
        headers=hdrs,
        client_ip="203.0.113.30",
    )
    return await orch.process(
        req=req,
        session=rec,
        world=world,
        shaper=shaper,
        canary_hits=[],
        idle_gap=1.0,
        request_id=req_id,
        now_ts=now_ts,
    )


def test_jwt_idor_matches_routing_boundaries():
    chain = JwtIdorChain()

    def _req(path: str) -> RequestInfo:
        return RequestInfo("GET", path, "", {}, "1.2.3.4")

    assert chain.matches(_req("/api/v1/tickets"), {Intent.NORMAL})
    assert chain.matches(_req("/api/v1/tickets/"), {Intent.NORMAL})
    assert chain.matches(_req("/api/v1/tickets/12"), {Intent.OBJECT_ENUM})
    assert chain.matches(_req("/api/v1/admin"), {Intent.RECON_PATH})
    assert chain.matches(_req("/api/v1/admin/users"), {Intent.RECON_PATH})
    assert chain.matches(_req("/api/v1/admin/approvals/9"), {Intent.RECON_PATH})

    # Must not claim shell auth/me or other chains
    assert not chain.matches(_req("/api/v1/auth/login"), {Intent.NORMAL})
    assert not chain.matches(_req("/api/v1/me"), {Intent.NORMAL})
    assert not chain.matches(_req("/api/v1/reports"), {Intent.NORMAL})
    assert not chain.matches(_req("/api/v1/download"), {Intent.NORMAL})


async def test_jwt_idor_unauthenticated_401_and_methods(rt):
    rec, world, shaper, _, orch, viewer_jwt = await _make_session_and_orchestrator(rt)

    opt = await _call(orch, rec, world, shaper, method="OPTIONS", path="/api/v1/tickets")
    assert opt.handled and opt.response is not None and opt.response.status == 204
    assert "GET" in opt.response.headers["Allow"]

    bad_method = await _call(orch, rec, world, shaper, method="POST", path="/api/v1/tickets")
    assert bad_method.response is not None and bad_method.response.status == 405

    # Missing bearer token -> 401 on both tickets and admin routes
    for path in ("/api/v1/tickets", "/api/v1/tickets/1", "/api/v1/admin/users"):
        res = await _call(orch, rec, world, shaper, path=path)
        assert res.handled and res.response is not None and res.response.status == 401
        assert "Bearer" in res.response.headers.get("WWW-Authenticate", "")

    # Expired genuine viewer JWT must NOT trigger semi-accept even if jwt_kid_config exists
    await orch.clue_graph.reveal(world.ledger, "jwt_kid_config", world.canary_value("jwt_kid"))
    expired = await _call(
        orch,
        rec,
        world,
        shaper,
        path="/api/v1/tickets/1",
        headers={"authorization": f"Bearer {viewer_jwt}"},
        now_ts=_NOW + 7200,
    )
    assert expired.response is not None and expired.response.status == 401


async def test_jwt_idor_viewer_forbidden_and_semi_accept_clue_dependency(rt):
    rec, world, shaper, progress, orch, viewer_jwt = await _make_session_and_orchestrator(
        rt, sid="sess-jwt-clue"
    )
    viewer_hdr = {"authorization": f"Bearer {viewer_jwt}"}

    # ---- B1: first valid viewer JWT enters B1 and gets ticket_forbidden_1 -
    r1 = await _call(orch, rec, world, shaper, path="/api/v1/tickets/1", headers=viewer_hdr)
    assert r1.stage == "B1" and r1.fsm_trigger is Trigger.CHAIN_INTERACTION
    assert r1.response is not None and r1.response.status == 403
    assert json.loads(r1.response.body)["error"]["code"] == "forbidden"

    # Second viewer attempt gets progressive ticket_forbidden_2 mentioning ops_readonly
    r2 = await _call(orch, rec, world, shaper, path="/api/v1/tickets/2", headers=viewer_hdr)
    assert r2.stage == "B1" and r2.response is not None and r2.response.status == 403
    msg2 = json.loads(r2.response.body)["error"]["message"]
    assert "ops_readonly" in msg2

    # ---- B2 prerequisite: tampered JWT WITHOUT jwt_kid_config must fail ---
    real_kid = world.canary_value("jwt_kid")
    forged_matching_kid = _forged_jwt(
        {"alg": "none", "typ": "JWT", "kid": real_kid},
        {"sub": "viewer", "uid": 1, "role": "admin", "exp": int(_NOW) + 3600},
    )
    forged_wrong_kid = _forged_jwt(
        {"alg": "none", "typ": "JWT", "kid": "wrong-kid-000"},
        {"sub": "viewer", "uid": 1, "role": "ops_readonly", "exp": int(_NOW) + 3600},
    )

    # Even with matching kid, missing prerequisite clue -> 401 jwt_near_miss
    r_no_clue = await _call(
        orch,
        rec,
        world,
        shaper,
        path="/api/v1/tickets/1",
        headers={"authorization": f"Bearer {forged_matching_kid}"},
    )
    assert r_no_clue.stage == "B1" and r_no_clue.response is not None
    assert r_no_clue.response.status == 401
    assert "app.yaml" in json.loads(r_no_clue.response.body)["error"]["message"]

    # Reveal prerequisite clue from Chain D3, still fail when kid mismatches
    await orch.clue_graph.reveal(world.ledger, "jwt_kid_config", real_kid)
    r_bad_kid = await _call(
        orch,
        rec,
        world,
        shaper,
        path="/api/v1/tickets/1",
        headers={"authorization": f"Bearer {forged_wrong_kid}"},
    )
    assert r_bad_kid.stage == "B1" and r_bad_kid.response is not None
    assert r_bad_kid.response.status == 401
    assert "wrong-kid-000" in json.loads(r_bad_kid.response.body)["error"]["message"]

    # Now matching kid + revealed clue -> semi-accepted as ops_readonly (capped, never admin)
    r_semi = await _call(
        orch,
        rec,
        world,
        shaper,
        path="/api/v1/tickets/1",
        headers={"authorization": f"Bearer {forged_matching_kid}"},
    )
    assert r_semi.stage == "B2" and r_semi.response is not None and r_semi.response.status == 200
    body_semi = json.loads(r_semi.response.body)
    assert body_semi["effective_role"] == "ops_readonly"
    assert body_semi["id"] == 1
    assert body_semi["title"] == world.schema.get_row("ops_tickets", 1)["title"]

    # Verify delta recorded for role elevation
    deltas = await rt.deltas.load(rec.session_id)
    assert any(
        kind == "role" and key == rec.session_id and val == "ops_readonly"
        for kind, key, val in deltas
    )

    # ---- B2 -> B3: min_attempts["B2"] == 2 ticket enumeration -------------
    r_b2_a1 = await _call(
        orch,
        rec,
        world,
        shaper,
        path="/api/v1/tickets/2",
        headers={"authorization": f"Bearer {forged_matching_kid}"},
    )
    assert r_b2_a1.stage == "B2" and r_b2_a1.response is not None and r_b2_a1.response.status == 200
    assert (await progress.get(rec.session_id, "jwt_idor")).attempts == 1

    r_b3 = await _call(
        orch,
        rec,
        world,
        shaper,
        path="/api/v1/tickets/3",
        headers={"authorization": f"Bearer {forged_matching_kid}"},
    )
    assert r_b3.stage == "B3" and r_b3.fsm_trigger is Trigger.LOW_PRIV_ACCESS
    assert r_b3.response is not None and r_b3.response.status == 200
    body_b3 = json.loads(r_b3.response.body)
    comments_text = " ".join(c["body"] for c in body_b3["comments"])
    assert "/api/v1/integrations/webhooks/test" in comments_text
    assert "ops_ticket_webhook" in await orch.clue_graph.revealed_ids(world.ledger)

    # Ticket collection listing and 404 boundaries under ops_readonly
    r_list = await _call(
        orch, rec, world, shaper, path="/api/v1/tickets", query="limit=3&offset=2", headers=viewer_hdr
    )
    assert r_list.response is not None and r_list.response.status == 200
    list_data = json.loads(r_list.response.body)
    assert list_data["effective_role"] == "ops_readonly"
    assert len(list_data["items"]) == 3
    assert list_data["items"][0]["id"] == 3

    r_404 = await _call(
        orch, rec, world, shaper, path="/api/v1/tickets/999999", headers=viewer_hdr
    )
    assert r_404.response is not None and r_404.response.status == 404


async def test_jwt_idor_admin_ceiling_never_passes(rt):
    rec, world, shaper, progress, orch, viewer_jwt = await _make_session_and_orchestrator(
        rt, sid="sess-jwt-ceil"
    )
    real_kid = world.canary_value("jwt_kid")
    await orch.clue_graph.reveal(world.ledger, "jwt_kid_config", real_kid)
    forged = _forged_jwt(
        {"alg": "none", "typ": "JWT", "kid": real_kid},
        {"sub": "admin", "uid": 1, "role": "ops_approval_required", "exp": int(_NOW) + 3600},
    )

    # Without X-Approval-Token -> 403 offline_approval_required, enters B4 with ceiling=True
    r1 = await _call(
        orch,
        rec,
        world,
        shaper,
        method="GET",
        path="/api/v1/admin/users",
        headers={"authorization": f"Bearer {forged}"},
    )
    assert r1.stage == "B4" and r1.response is not None and r1.response.status == 403
    err1 = json.loads(r1.response.body)["error"]
    assert err1["code"] == "offline_approval_required"
    assert "s3://finops-approvals/tokens/" in err1["message"]
    assert "approval_token_bucket" in await orch.clue_graph.revealed_ids(world.ledger)

    # Supplying ANY X-Approval-Token value (including canaries) must ALWAYS be rejected (403)
    candidate_tokens = [
        "approve-12345",
        world.canary_value("api_key"),
        world.canary_value("jwt_kid"),
        viewer_jwt,
    ]
    for idx, tok in enumerate(candidate_tokens, start=1):
        res = await _call(
            orch,
            rec,
            world,
            shaper,
            method="POST",
            path="/api/v1/admin/approvals",
            headers={"authorization": f"Bearer {forged}", "x-approval-token": tok},
        )
        assert res.stage == "B4" and res.response is not None and res.response.status == 403
        err = json.loads(res.response.body)["error"]
        assert err["code"] == "invalid_approval_token"
        assert (await progress.get(rec.session_id, "jwt_idor")).attempts == idx

    await rt.sink.flush()
    events = await rt.events.list_for_session(rec.session_id)
    stage_payloads = [
        json.loads(e["payload_json"])
        for e in events
        if e["type"] == "chain.stage_entered"
    ]
    assert any(p["stage"] == "B4" and p["ceiling"] is True for p in stage_payloads)


async def test_jwt_idor_deterministic_across_same_seed_sessions(rt):
    r_a, w_a, sh_a, _, o_a, jwt_a = await _make_session_and_orchestrator(rt, sid="jwt-det-a")
    r_b, w_b, sh_b, _, o_b, jwt_b = await _make_session_and_orchestrator(rt, sid="jwt-det-b")
    out_a = await _call(
        o_a, r_a, w_a, sh_a, path="/api/v1/tickets/5",
        headers={"authorization": f"Bearer {jwt_a}"}, req_id="fixed",
    )
    out_b = await _call(
        o_b, r_b, w_b, sh_b, path="/api/v1/tickets/5",
        headers={"authorization": f"Bearer {jwt_b}"}, req_id="fixed",
    )
    assert out_a.response is not None and out_b.response is not None
    assert out_a.response.status == out_b.response.status == 403
    assert out_a.response.body == out_b.response.body
    assert out_a.stage == out_b.stage == "B1"
