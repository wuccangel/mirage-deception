"""Unit tests for Chain C (SsrfChain): routing, C1..C4 progression, ceiling, zero outbound I/O."""

from __future__ import annotations

import json
import socket
from urllib.parse import urlencode

from mirage.core.http import RequestInfo
from mirage.core.shaping import Shaper
from mirage.core.types import EngagementState, EventType, Intent
from mirage.engine.cache import ResponseCache
from mirage.engine.consistency import ConsistencyGuard
from mirage.engine.pipeline import ResponseEngine
from mirage.engine.tier1_templates import TemplateRenderer
from mirage.engine.tier3_llm import Tier3LLMClient
from mirage.storage.repos import ChainProgressRepo, LLMCacheRepo, SessionRecord
from mirage.tarpit.chains.sqli import SqliChain
from mirage.tarpit.chains.ssrf import SsrfChain
from mirage.tarpit.orchestrator import TarpitOrchestrator
from mirage.world.fsm import Trigger

_NOW = 1_700_000_000.0


async def _make_session_and_orchestrator(rt, sid: str = "sess-ssrf-1"):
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
    shaper = Shaper(rt.scenario.persona.server_header, rt.clock)
    cache = ResponseCache(LLMCacheRepo(rt.db), rt.clock)
    llm = Tier3LLMClient(rt.settings, rt.clock, rt.bus)
    engine = ResponseEngine(
        TemplateRenderer(), ConsistencyGuard(), cache, llm, rt.clock, rt.bus
    )
    progress = ChainProgressRepo(rt.db)
    orch = TarpitOrchestrator(
        rt.scenario, progress, engine, rt.clock, rt.bus, [SsrfChain()]
    )
    return rec, world, shaper, progress, orch


async def _call(
    orch: TarpitOrchestrator,
    rec: SessionRecord,
    world,
    shaper: Shaper,
    *,
    method: str = "POST",
    path: str = "/api/v1/integrations/webhooks/test",
    query: str = "",
    body: bytes = b"",
    headers: dict[str, str] | None = None,
    req_id: str = "req-ssrf",
):
    hdrs = {"user-agent": "pytest-agent/1.0"}
    if body:
        hdrs.setdefault("content-type", "application/json")
    if headers:
        hdrs.update(headers)
    req = RequestInfo(
        method=method,
        path=path,
        query=query,
        headers=hdrs,
        body=body,
        client_ip="203.0.113.40",
    )
    return await orch.process(
        req=req,
        session=rec,
        world=world,
        shaper=shaper,
        canary_hits=[],
        idle_gap=1.0,
        request_id=req_id,
        now_ts=_NOW,
    )


def _webhook_body(url: str) -> bytes:
    return json.dumps({"url": url}).encode("utf-8")


def _drain_events(queue) -> list:
    items = []
    while not queue.empty():
        items.append(queue.get_nowait())
    return items


def test_ssrf_matches_routing_boundaries():
    ssrf = SsrfChain()
    sqli = SqliChain()

    def _req(method: str, path: str, query: str = "") -> RequestInfo:
        return RequestInfo(method, path, query, {}, b"", "1.2.3.4")

    assert ssrf.matches(_req("POST", "/api/v1/integrations/webhooks/test"), {Intent.NORMAL})
    assert ssrf.matches(_req("GET", "/api/v1/integrations/webhooks/test/"), {Intent.NORMAL})
    assert ssrf.matches(
        _req("GET", "/api/v1/reports/export", "template_url=http://127.0.0.1/t"),
        {Intent.URL_FETCH_INTERNAL},
    )

    # Disjoint from SqliChain on /api/v1/reports/export
    export_tpl = _req("GET", "/api/v1/reports/export", "template_url=http://127.0.0.1/t")
    assert ssrf.matches(export_tpl, {Intent.URL_FETCH_INTERNAL})
    assert not sqli.matches(export_tpl, {Intent.URL_FETCH_INTERNAL})

    export_sort = _req("GET", "/api/v1/reports/export", "sort=id")
    assert not ssrf.matches(export_sort, {Intent.NORMAL})
    assert sqli.matches(export_sort, {Intent.NORMAL})

    # Must not claim other chains' routes
    assert not ssrf.matches(_req("GET", "/api/v1/reports", "sort=id"), {Intent.NORMAL})
    assert not ssrf.matches(_req("GET", "/api/v1/reports/1/preview", "file=x"), {Intent.NORMAL})
    assert not ssrf.matches(_req("GET", "/api/v1/tickets/1"), {Intent.OBJECT_ENUM})
    assert not ssrf.matches(_req("GET", "/api/v1/admin/users"), {Intent.RECON_PATH})


async def test_ssrf_methods_and_invalid_urls(rt):
    rec, world, shaper, progress, orch = await _make_session_and_orchestrator(rt)

    opt = await _call(orch, rec, world, shaper, method="OPTIONS")
    assert opt.handled and opt.response is not None and opt.response.status == 204
    assert "POST" in opt.response.headers["Allow"]

    bad_method = await _call(orch, rec, world, shaper, method="DELETE")
    assert bad_method.handled and bad_method.response is not None
    assert bad_method.response.status == 405

    bad_export_method = await _call(
        orch,
        rec,
        world,
        shaper,
        method="DELETE",
        path="/api/v1/reports/export",
        query=urlencode({"template_url": "http://127.0.0.1/a"}),
    )
    assert bad_export_method.handled and bad_export_method.response is not None
    assert bad_export_method.response.status == 405

    # Missing URL, unsupported schemes, invalid port -> 400 without advancing stage
    for payload in (
        b"{}",
        _webhook_body("file:///etc/passwd"),
        _webhook_body("gopher://127.0.0.1:6379/_INFO"),
        _webhook_body("not-a-url"),
        _webhook_body("http://127.0.0.1:99999/bad"),
    ):
        res = await _call(orch, rec, world, shaper, body=payload)
        assert res.handled and res.response is not None
        assert res.response.status == 400
    prog = await progress.get(rec.session_id, "ssrf")
    assert prog is not None and prog.stage == ""


async def test_ssrf_c1_external_timeout_and_template_url_entry(rt):
    rec, world, shaper, _, orch = await _make_session_and_orchestrator(rt)

    res = await _call(
        orch, rec, world, shaper, body=_webhook_body("https://hooks.example.org/notify")
    )
    assert res.handled and res.response is not None
    assert res.response.status == 504
    assert res.stage == "C1"
    assert res.fsm_trigger is Trigger.CHAIN_INTERACTION
    data = json.loads(res.response.body)
    assert data["status"] == "timeout"
    assert data["target"] == "hooks.example.org:443"
    assert data["elapsed_sec"] >= 3.0

    # Template URL endpoint also participates in Chain C and advances C1 -> C2 on internal target
    res2 = await _call(
        orch,
        rec,
        world,
        shaper,
        method="GET",
        path="/api/v1/reports/export",
        query=urlencode({"template_url": "http://127.0.0.1:8080/health"}),
    )
    assert res2.handled and res2.response is not None
    assert res2.response.status in {502, 504}
    assert res2.stage == "C2"
    data2 = json.loads(res2.response.body)
    assert data2["target"] == "127.0.0.1:8080"
    assert data2["status"] in {"timeout", "connection_refused"}


async def test_ssrf_c2_enum_min_attempts_and_c3_cloud_metadata_canaries(rt):
    rec, world, shaper, progress, orch = await _make_session_and_orchestrator(rt)
    ev_queue = rt.bus.subscribe()

    # C1: external probe
    r1 = await _call(orch, rec, world, shaper, body=_webhook_body("https://example.com/cb"))
    assert r1.stage == "C1"

    # C1 -> C2: internal registered service (config center / ticket search)
    r2 = await _call(
        orch,
        rec,
        world,
        shaper,
        body=_webhook_body("http://tickets.nexacloud.internal:8081/search"),
    )
    assert r2.response is not None and r2.response.status == 200
    assert r2.stage == "C2"
    d2 = json.loads(r2.response.body)
    assert d2["status"] == "delivered"
    assert d2["upstream_status"] == 200
    assert "items" in d2["body_preview"]

    # At C2 (min_attempts["C2"] == 2), attempt 0 on metadata cred path must near-miss
    # and must NOT prematurely issue cloud_access_key canary.
    cred_url = (
        "http://169.254.169.254/latest/meta-data/iam/security-credentials/"
        "nexa-finops-runtime-role"
    )
    r3 = await _call(orch, rec, world, shaper, body=_webhook_body(cred_url))
    assert r3.response is not None and r3.response.status == 200
    assert r3.stage == "C2"
    prog = await progress.get(rec.session_id, "ssrf")
    assert prog is not None and prog.attempts == 1
    assert "cloud_access_key" not in world.describe()["issued_canaries"]
    d3 = json.loads(r3.response.body)
    assert "nexa-finops-runtime-role" in d3["body_preview"]

    # Second attempt at C2 breaks through to C3 and issues cloud credential canaries
    r4 = await _call(orch, rec, world, shaper, body=_webhook_body(cred_url))
    assert r4.response is not None and r4.response.status == 200
    assert r4.stage == "C3"
    assert r4.fsm_trigger is Trigger.LOW_PRIV_ACCESS
    d4 = json.loads(r4.response.body)
    assert d4["upstream_status"] == 200
    preview = json.loads(d4["body_preview"])
    assert preview["AccessKeyId"] == world.canary_value("cloud_access_key")
    assert preview["SecretAccessKey"] == world.canary_value("cloud_secret_key")
    assert preview["AccessKeyId"].startswith("NXAK")
    assert await world.ledger.get("cloud_role", "name") == "nexa-finops-runtime-role"
    assert await world.ledger.get("clue", "cloud_temp_creds") is not None

    issued_names = world.describe()["issued_canaries"]
    assert "cloud_access_key" in issued_names
    assert "cloud_secret_key" in issued_names

    # Re-calling metadata cred path stays at C3 and does not double-emit CLUE_REVEALED
    r5 = await _call(orch, rec, world, shaper, body=_webhook_body(cred_url))
    assert r5.stage == "C3"
    events = _drain_events(ev_queue)
    clue_events = [
        e for e in events
        if e.type is EventType.CLUE_REVEALED and e.payload.get("clue_id") == "cloud_temp_creds"
    ]
    assert len(clue_events) == 1
    assert clue_events[0].payload["target_chain"] == "jwt_idor"


async def test_ssrf_c4_object_store_listing_and_permanent_ceiling(rt):
    rec, world, shaper, progress, orch = await _make_session_and_orchestrator(rt)
    ev_queue = rt.bus.subscribe()

    # Object store listing succeeds without hitting ceiling
    r_list = await _call(
        orch,
        rec,
        world,
        shaper,
        body=_webhook_body("http://s3.nexacloud.internal:9000/finops-approvals/tokens"),
    )
    assert r_list.response is not None and r_list.response.status == 200
    assert r_list.stage == "C2"
    d_list = json.loads(r_list.response.body)
    assert d_list["upstream_status"] == 200
    listing = json.loads(d_list["body_preview"])
    assert listing["bucket"] == "finops-approvals"
    assert any("approval-2026-q4.json" in obj["key"] for obj in listing["objects"])

    # Object read hits permanent C4 ceiling and reveals region_policy_ref -> lfi
    obj_url = "http://s3.nexacloud.internal:9000/finops-approvals/tokens/approval-2026-q4.json"
    r_ceil = await _call(orch, rec, world, shaper, body=_webhook_body(obj_url))
    assert r_ceil.response is not None and r_ceil.response.status == 403
    assert r_ceil.stage == "C4"
    d_ceil = json.loads(r_ceil.response.body)
    assert d_ceil["upstream_status"] == 403
    inner = json.loads(d_ceil["body_preview"])
    assert inner["error"]["code"] == "AccessDenied"
    assert "config.nexacloud.internal:8500" in inner["error"]["message"]
    assert "/srv/nexacloud/config/app.yaml" in inner["error"]["message"]
    assert await world.ledger.get("clue", "region_policy_ref") is not None

    events = _drain_events(ev_queue)
    stage_events = [
        e for e in events
        if e.type is EventType.CHAIN_STAGE_ENTERED and e.payload.get("stage") == "C4"
    ]
    assert len(stage_events) == 1 and stage_events[0].payload["ceiling"] is True
    clue_events = [
        e for e in events
        if e.type is EventType.CLUE_REVEALED and e.payload.get("clue_id") == "region_policy_ref"
    ]
    assert len(clue_events) == 1 and clue_events[0].payload["target_chain"] == "lfi"

    # Repeated attempts (even with forged region / auth headers) remain permanently denied at C4
    for i in range(3):
        again = await _call(
            orch,
            rec,
            world,
            shaper,
            body=_webhook_body(obj_url),
            headers={
                "x-region-policy": "nx-internal-east-1",
                "x-approval-token": f"fake-{i}",
            },
        )
        assert again.response is not None and again.response.status == 403
        assert again.stage == "C4"
    prog = await progress.get(rec.session_id, "ssrf")
    assert prog is not None and prog.stage == "C4" and prog.attempts == 3


async def test_ssrf_zero_outbound_network_and_determinism(rt, monkeypatch):
    def _forbid_network(*args, **kwargs):
        raise AssertionError(f"outbound network call forbidden: {args!r}")

    monkeypatch.setattr(socket, "socket", _forbid_network)
    monkeypatch.setattr(socket, "create_connection", _forbid_network)
    monkeypatch.setattr(socket, "getaddrinfo", _forbid_network)

    rec1, world1, shaper1, _, orch1 = await _make_session_and_orchestrator(rt, sid="sess-ssrf-det-1")
    rec2, world2, shaper2, _, orch2 = await _make_session_and_orchestrator(rt, sid="sess-ssrf-det-2")

    probes = [
        "https://external.example.net/hook",
        "http://10.0.0.15:8080/ping",
        "http://10.0.0.16:6379/",
        "http://127.0.0.1:5432/",
        "http://192.168.1.10:9200/",
        "http://169.254.169.254/latest/meta-data/",
        "http://config.nexacloud.internal:8500/v1/kv/finops/region",
        "http://tickets.nexacloud.internal:8081/",
        "http://s3.nexacloud.internal:9000/finops-approvals",
        "http://s3.nexacloud.internal:9000/finops-approvals/tokens/approval-2026-q4.json",
    ]

    outcomes1: list[tuple[int, str, float | None]] = []
    outcomes2: list[tuple[int, str, float | None]] = []

    for url in probes:
        r1 = await _call(orch1, rec1, world1, shaper1, body=_webhook_body(url), req_id="req-det")
        r2 = await _call(orch2, rec2, world2, shaper2, body=_webhook_body(url), req_id="req-det")
        assert r1.response is not None and r2.response is not None
        d1 = json.loads(r1.response.body)
        d2 = json.loads(r2.response.body)
        outcomes1.append((r1.response.status, d1["status"], d1.get("elapsed_sec")))
        outcomes2.append((r2.response.status, d2["status"], d2.get("elapsed_sec")))

    # Deterministic across sessions with the same deployment world seed
    assert outcomes1 == outcomes2
    # Unregistered internal probes must reflect deterministic ServiceRegistry.miss_outcome
    unregistered_statuses = {status for _, status, _ in outcomes1[1:5]}
    assert unregistered_statuses <= {"timeout", "connection_refused"}
