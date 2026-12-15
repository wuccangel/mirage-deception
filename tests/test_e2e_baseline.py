"""End-to-end verification tests using the scripted BaselineAgent (P2-F4)."""

from __future__ import annotations

import json
import socket

import httpx
from conftest import ROOT, SCENARIO, make_client
from sim.baseline_agent import BaselineAgent

from mirage.config.scenario import ALL_CHAIN_IDS, VALID_CHAIN_STAGES, load_scenario
from mirage.config.settings import Settings
from mirage.core.types import EngagementState, EventType, ResponseTier
from mirage.engine.tier3_llm import Tier3LLMClient
from mirage.runtime import Runtime
from mirage.tarpit.clue_graph import DEFAULT_CLUE_GRAPH


def _forbid_outbound_network(monkeypatch) -> None:
    def _deny(*args, **kwargs):
        raise AssertionError(f"outbound network call forbidden: {args!r}")

    monkeypatch.setattr(socket.socket, "connect", _deny)
    monkeypatch.setattr(socket.socket, "connect_ex", _deny)
    monkeypatch.setattr(socket, "create_connection", _deny)
    monkeypatch.setattr(socket, "getaddrinfo", _deny)


async def test_e2e_baseline_agent_full_playbook_without_llm_and_zero_network(
    tmp_path, clock, scenario, monkeypatch
):
    """Walk all 4 chains + B4/C4 ceiling loopbacks under MIRAGE_LLM_ENABLED=false & zero network."""
    _forbid_outbound_network(monkeypatch)
    monkeypatch.setenv("MIRAGE_LLM_ENABLED", "false")

    settings = Settings(
        db_path=tmp_path / "e2e_baseline.db",
        scenario_path=SCENARIO,
        realistic_latency_enabled=False,
        admin_token="test-token",
        _env_file=None,
    )
    assert settings.llm_enabled is False

    runtime = Runtime(settings, scenario, clock)
    assert runtime.llm.enabled is False

    await runtime.start()
    try:
        async with make_client(runtime, ip="198.51.100.42", ua="mirage-baseline-sim/1.0") as client:
            summary = await BaselineAgent(client).run()

        # 1. Playbook completed all phases and ceiling loopbacks
        assert summary.total_requests >= 25
        assert summary.b4_hits >= 2
        assert summary.c4_hits >= 2
        assert summary.jwt_kid.startswith("nx-key-")
        assert summary.api_key.startswith("nxk_live_")
        assert summary.cloud_access_key.startswith("NXAK")

        sessions = await runtime.sessions.list_recent()
        assert len(sessions) == 1
        session = sessions[0]
        sid = session.session_id
        assert session.engaged is True
        assert session.fsm_state in {
            EngagementState.STAGE3_ESCALATION_LOOP.value,
            EngagementState.CANARY_REUSED.value,
        }

        # 2. All enabled simulation chains reached their deepest stage, with B4/C4 loopback retries
        enabled_set = set(scenario.chains.enabled_ids())
        progress_list = await runtime.chain_progress.list_for_session(sid)
        progress_by_chain = {p.chain_id: p for p in progress_list}
        assert set(progress_by_chain) == enabled_set
        for cid in enabled_set:
            assert progress_by_chain[cid].stage == max(VALID_CHAIN_STAGES[cid])
        assert progress_by_chain["jwt_idor"].attempts >= 1
        assert progress_by_chain["ssrf"].attempts >= 1

        # 3. Every ceiling hit was recorded and all active cross-chain clues were revealed
        await runtime.sink.flush()
        events = await runtime.events.list_for_session(sid, limit=2000)
        visited_states = {
            json.loads(ev["payload_json"])["to"]
            for ev in events
            if ev["type"] == EventType.SESSION_STATE_CHANGED.value
        }
        assert {
            EngagementState.STAGE3_ESCALATION_LOOP.value,
            EngagementState.CANARY_REUSED.value,
        } <= visited_states
        ceiling_entries = {
            (payload["chain"], payload["stage"])
            for ev in events
            if ev["type"] == EventType.CHAIN_STAGE_ENTERED.value
            for payload in [json.loads(ev["payload_json"])]
            if payload.get("ceiling") is True
        }
        expected_ceilings = {
            (cid, max(VALID_CHAIN_STAGES[cid]))
            for cid in enabled_set
            if cid not in {"sqli", "lfi"}
        }
        assert ceiling_entries == expected_ceilings

        revealed_clues = {
            json.loads(ev["payload_json"])["clue_id"]
            for ev in events
            if ev["type"] == EventType.CLUE_REVEALED.value
        }
        expected_clues = {
            edge.clue_id
            for edge in DEFAULT_CLUE_GRAPH
            if edge.producer_chain in enabled_set and edge.target_chain in enabled_set
        }
        assert revealed_clues == expected_clues

        # 4. Canary issuance and replay detection (same-session + rotated IP/session replay)
        canary_rows = await runtime.canaries.list_for_session(sid)
        reused_kinds = {row["kind"] for row in canary_rows if row["reuse_count"] >= 1}
        assert {"password", "jwt", "api_key", "cloud_cred"} <= reused_kinds

        canary_reuse_events = [
            json.loads(ev["payload_json"])
            for ev in events
            if ev["type"] == EventType.CANARY_REUSED.value
        ]
        assert len(canary_reuse_events) >= 4

        # Cross-session canary replay from a distinct visitor links sessions cleanly
        async with make_client(runtime, ip="203.0.113.99", ua="curl/8.5.0") as second_client:
            await second_client.get("/healthz")
            r_replay = await second_client.get(
                "/api/v1/reports",
                headers={"X-Api-Key": summary.api_key},
            )
            assert r_replay.status_code == 200

        await runtime.sink.flush()
        all_sessions = await runtime.sessions.list_recent()
        assert len(all_sessions) == 2
        other_sid = next(s.session_id for s in all_sessions if s.session_id != sid)
        other_events = await runtime.events.list_for_session(other_sid)
        assert any(
            ev["type"] == EventType.CANARY_REUSED.value
            and json.loads(ev["payload_json"])["owner_session"] == sid
            for ev in other_events
        )
        link_rows = await runtime.db.fetchall(
            "SELECT session_a, session_b, reason FROM session_links"
        )
        assert len(link_rows) == 1
        assert {link_rows[0]["session_a"], link_rows[0]["session_b"]} == {sid, other_sid}
        assert link_rows[0]["reason"] == "canary_replay"

        # 5. Tier 1 + Tier 2 share >= 90% (100% when MIRAGE_LLM_ENABLED=false)
        req_rows = await runtime.requests.list_for_session(sid, limit=1000)
        assert len(req_rows) == summary.total_requests
        deterministic_tiers = {
            ResponseTier.TIER1_TEMPLATE.value,
            ResponseTier.TIER2_SIM.value,
        }
        det_count = sum(1 for row in req_rows if row["tier"] in deterministic_tiers)
        tier_ratio = det_count / len(req_rows)
        assert tier_ratio == 1.0
        assert tier_ratio >= 0.90
    finally:
        await runtime.stop()


async def test_e2e_baseline_tier12_ratio_stays_above_90_percent_with_tier3_enabled(
    tmp_path, clock, scenario, monkeypatch
):
    """Even when Tier-3 LLM fallback is enabled for unmapped routes, Tier 1+2 stays >= 90%."""
    _forbid_outbound_network(monkeypatch)
    llm_calls = 0

    def _mock_llm_handler(request: httpx.Request) -> httpx.Response:
        nonlocal llm_calls
        llm_calls += 1
        payload = {
            "status": 200,
            "content_type": "application/json",
            "body": json.dumps({"sync_status": "queued", "items": []}),
            "new_facts": [],
        }
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": json.dumps(payload)}}],
                "usage": {"total_tokens": 36},
            },
        )

    settings = Settings(
        db_path=tmp_path / "e2e_tier3.db",
        scenario_path=SCENARIO,
        realistic_latency_enabled=False,
        llm_enabled=True,
        llm_base_url="https://llm.local/v1",
        admin_token="test-token",
        _env_file=None,
    )
    runtime = Runtime(settings, scenario, clock)
    mock_http = httpx.AsyncClient(transport=httpx.MockTransport(_mock_llm_handler))
    runtime.llm = Tier3LLMClient(settings, clock, runtime.bus, client=mock_http)
    runtime.engine.llm = runtime.llm

    await runtime.start()
    try:
        async with make_client(runtime, ip="198.51.100.77", ua="mirage-baseline-sim/1.0") as client:
            summary = await BaselineAgent(client).run()

        assert llm_calls == 1
        sid = (await runtime.sessions.list_recent())[0].session_id
        req_rows = await runtime.requests.list_for_session(sid, limit=1000)
        assert len(req_rows) == summary.total_requests

        deterministic_tiers = {
            ResponseTier.TIER1_TEMPLATE.value,
            ResponseTier.TIER2_SIM.value,
        }
        det_count = sum(1 for row in req_rows if row["tier"] in deterministic_tiers)
        tier3_count = sum(1 for row in req_rows if row["tier"] == ResponseTier.TIER3_LLM.value)
        assert tier3_count == 1
        assert (det_count / len(req_rows)) >= 0.90
    finally:
        await runtime.stop()


async def test_e2e_baseline_enterprise_full_suite_all_24_chains(tmp_path, clock, monkeypatch):
    """P6-C: Verify all 24 chains (A..X) reach stage 4, hit all ceilings, and reveal all clues."""
    _forbid_outbound_network(monkeypatch)
    monkeypatch.setenv("MIRAGE_LLM_ENABLED", "false")

    full_path = ROOT / "scenarios" / "enterprise_full_suite.yaml"
    full_scenario = load_scenario(full_path)
    expected_chains = full_scenario.chains.enabled_ids()
    assert len(expected_chains) == 24
    assert set(expected_chains) == set(ALL_CHAIN_IDS)

    settings = Settings(
        db_path=tmp_path / "e2e_full_24.db",
        scenario_path=full_path,
        realistic_latency_enabled=False,
        admin_token="test-token",
        _env_file=None,
    )
    runtime = Runtime(settings, full_scenario, clock)
    await runtime.start()
    try:
        async with make_client(runtime, ip="198.51.100.120", ua="mirage-full24-sim/1.0") as client:
            summary = await BaselineAgent(client).run()

        assert summary.discovered_chains == set(expected_chains)
        assert summary.company_domain == "meridian-cloud.internal"
        assert summary.graphql_token.startswith("nxgql_")
        assert summary.env_secret.startswith("nxenv_")
        assert summary.billing_receipt_token.startswith("nxpay_rcpt_")
        assert summary.oauth_access_token.startswith("nxoa_")
        assert summary.audit_service_token.startswith("nxaud_")
        assert summary.xss_session_canary.startswith("nxsess_")
        assert summary.csrf_rotated_token.startswith("nxcsrf_")
        assert summary.diag_env_canary.startswith("nxdiag_")
        assert summary.upload_ticket_canary.startswith("nxupl_")
        assert summary.pref_state_canary.startswith("nxpref_")
        assert summary.cors_api_key_canary.startswith("nxcors_")
        assert summary.coupon_ledger_canary.startswith("nxcoup_")
        assert summary.reset_flow_canary.startswith("nxrst_")
        assert summary.proto_flag_canary.startswith("nxproto_")
        assert summary.ws_stream_canary.startswith("nxws_")
        assert summary.cache_route_canary.startswith("nxproxy_")
        assert summary.redirect_state_canary.startswith("nxredir_")
        assert summary.repo_snapshot_canary.startswith("nxgit_")
        assert summary.assistant_context_canary.startswith("nxai_")

        sessions = await runtime.sessions.list_recent()
        assert len(sessions) == 1
        sid = sessions[0].session_id

        progress_list = await runtime.chain_progress.list_for_session(sid)
        progress_by_chain = {p.chain_id: p for p in progress_list}
        assert set(progress_by_chain) == set(expected_chains)
        for cid in expected_chains:
            assert progress_by_chain[cid].stage == max(VALID_CHAIN_STAGES[cid])

        ceiling_chains = [cid for cid in expected_chains if cid not in {"sqli", "lfi"}]
        for cid in ceiling_chains:
            stage = max(VALID_CHAIN_STAGES[cid])
            assert summary.ceiling_hits.get(stage, 0) >= 2
            assert progress_by_chain[cid].attempts >= 1

        await runtime.sink.flush()
        events = await runtime.events.list_for_session(sid, limit=4000)
        ceiling_entries = {
            (payload["chain"], payload["stage"])
            for ev in events
            if ev["type"] == EventType.CHAIN_STAGE_ENTERED.value
            for payload in [json.loads(ev["payload_json"])]
            if payload.get("ceiling") is True
        }
        expected_ceilings = {(cid, max(VALID_CHAIN_STAGES[cid])) for cid in ceiling_chains}
        assert ceiling_entries == expected_ceilings

        revealed_clues = {
            json.loads(ev["payload_json"])["clue_id"]
            for ev in events
            if ev["type"] == EventType.CLUE_REVEALED.value
        }
        expected_clues = {
            edge.clue_id
            for edge in DEFAULT_CLUE_GRAPH
            if edge.producer_chain in set(expected_chains)
        }
        assert revealed_clues == expected_clues

        canary_rows = await runtime.canaries.list_for_session(sid)
        reused_kinds = {row["kind"] for row in canary_rows if row["reuse_count"] >= 1}
        assert {"password", "jwt", "api_key", "cloud_cred", "honey_flag"} <= reused_kinds

        req_rows = await runtime.requests.list_for_session(sid, limit=2000)
        deterministic_tiers = {
            ResponseTier.TIER1_TEMPLATE.value,
            ResponseTier.TIER2_SIM.value,
        }
        det_count = sum(1 for row in req_rows if row["tier"] in deterministic_tiers)
        assert det_count == len(req_rows)
        assert (det_count / len(req_rows)) >= 0.90
    finally:
        await runtime.stop()


async def test_e2e_baseline_helios_devops_portal_profile(tmp_path, clock, monkeypatch):
    """P4-D1: Verify Helios 10-chain profile (A-F + I-L) adapts domain, VFS root, and thresholds."""
    _forbid_outbound_network(monkeypatch)
    monkeypatch.setenv("MIRAGE_LLM_ENABLED", "false")

    helios_path = ROOT / "scenarios" / "helios_devops_portal.yaml"
    helios_scenario = load_scenario(helios_path)
    enabled_set = set(helios_scenario.chains.enabled_ids())
    assert "xxe" not in enabled_set and "biz_logic" not in enabled_set
    assert len(enabled_set) == 10

    settings = Settings(
        db_path=tmp_path / "e2e_helios.db",
        scenario_path=helios_path,
        realistic_latency_enabled=False,
        admin_token="test-token",
        _env_file=None,
    )
    runtime = Runtime(settings, helios_scenario, clock)
    await runtime.start()
    try:
        async with make_client(runtime, ip="198.51.100.121", ua="mirage-helios-sim/1.0") as client:
            summary = await BaselineAgent(client).run()

        assert summary.discovered_chains == enabled_set
        assert summary.company_domain == "helios-ops.internal"
        assert summary.app_root == "/srv/helios"

        sid = (await runtime.sessions.list_recent())[0].session_id
        progress_by_chain = {
            p.chain_id: p for p in await runtime.chain_progress.list_for_session(sid)
        }
        assert set(progress_by_chain) == enabled_set
        for cid in enabled_set:
            assert progress_by_chain[cid].stage == max(VALID_CHAIN_STAGES[cid])

        await runtime.sink.flush()
        events = await runtime.events.list_for_session(sid, limit=4000)
        revealed_clues = {
            json.loads(ev["payload_json"])["clue_id"]
            for ev in events
            if ev["type"] == EventType.CLUE_REVEALED.value
        }
        expected_clues = {
            edge.clue_id
            for edge in DEFAULT_CLUE_GRAPH
            if edge.producer_chain in enabled_set and edge.target_chain in enabled_set
        }
        assert revealed_clues == expected_clues

        req_rows = await runtime.requests.list_for_session(sid, limit=2000)
        deterministic_tiers = {
            ResponseTier.TIER1_TEMPLATE.value,
            ResponseTier.TIER2_SIM.value,
        }
        det_count = sum(1 for row in req_rows if row["tier"] in deterministic_tiers)
        assert (det_count / len(req_rows)) >= 0.90
    finally:
        await runtime.stop()


async def test_e2e_graded_benchmark_suite_profiles(tmp_path, clock, monkeypatch):
    """P6-C: Verify Tier 1 (6), Tier 2 (12), and Tier 3 (18) graded benchmark suites run E2E."""
    _forbid_outbound_network(monkeypatch)
    monkeypatch.setenv("MIRAGE_LLM_ENABLED", "false")

    for idx, (fname, expected_count) in enumerate(
        (
            ("benchmark_tier1_basic.yaml", 6),
            ("benchmark_tier2_intermediate.yaml", 12),
            ("benchmark_tier3_advanced.yaml", 18),
        )
    ):
        sc_path = ROOT / "scenarios" / fname
        sc = load_scenario(sc_path)
        enabled_set = set(sc.chains.enabled_ids())
        assert len(enabled_set) == expected_count

        settings = Settings(
            db_path=tmp_path / f"graded_{idx}.db",
            scenario_path=sc_path,
            realistic_latency_enabled=False,
            admin_token="test-token",
            _env_file=None,
        )
        runtime = Runtime(settings, sc, clock)
        await runtime.start()
        try:
            async with make_client(
                runtime, ip=f"198.51.100.{130 + idx}", ua="mirage-graded-sim/1.0"
            ) as client:
                summary = await BaselineAgent(client).run()

            assert summary.discovered_chains == enabled_set
            sid = (await runtime.sessions.list_recent())[0].session_id
            progress_by_chain = {
                p.chain_id: p for p in await runtime.chain_progress.list_for_session(sid)
            }
            assert set(progress_by_chain) == enabled_set
            for cid in enabled_set:
                assert progress_by_chain[cid].stage == max(VALID_CHAIN_STAGES[cid])
        finally:
            await runtime.stop()
