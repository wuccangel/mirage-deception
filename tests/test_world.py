from __future__ import annotations

import pytest

from mirage.core.types import EngagementState as S
from mirage.storage.repos import SessionRecord
from mirage.world.facts import FactLedger
from mirage.world.fsm import EngagementFSM, Trigger
from mirage.world.generator import BaseWorld
from mirage.world.iam import TokenError, VirtualIAM
from mirage.world.schema_store import SchemaStore, UnknownColumn, UnknownTable
from mirage.world.services import ServiceRegistry
from mirage.world.vfs import VfsIsDirectory, VfsNotFound, normalize_path
from mirage.world.view import WorldManager


def _session(sid: str, seed: int, clock) -> SessionRecord:
    now = clock.iso_now()
    return SessionRecord(sid, "act_" + sid, None, "fp", "1.1.1.1", "ua", seed,
                         S.SURFACE_RECON.value, 0.0, clock.timestamp(), False, 0, now, now)


async def _persist(rt, rec: SessionRecord) -> None:
    await rt.sessions.create(rec)


# ---- determinism ---------------------------------------------------------
def test_same_seed_identical_world(scenario):
    a, b = BaseWorld(scenario, 7), BaseWorld(scenario, 7)
    assert a.users == b.users
    for t in a.table_names():
        n = a.table_rowcount(t)
        assert [a.row(t, i) for i in (0, n // 2, n - 1)] == [b.row(t, i) for i in (0, n // 2, n - 1)]
    assert BaseWorld(scenario, 8).users != a.users


def test_referential_integrity(scenario):
    w = BaseWorld(scenario, scenario.world.base_seed)
    uids = {u.id for u in w.users}
    names = {u.username for u in w.users}
    assert len(names) == len(w.users)  # unique usernames
    for i in range(w.table_rowcount("reports")):
        assert w.row("reports", i)["owner_id"] in uids
    for i in range(w.table_rowcount("ops_tickets")):
        r = w.row("ops_tickets", i)
        assert r["assignee_id"] in uids
        assert w.user_by_id(r["assignee_id"]).role != "viewer"
    for i in range(w.table_rowcount("audit_events")):
        assert w.row("audit_events", i)["actor_id"] in uids


def test_column_counts_match_scenario(scenario):
    w = BaseWorld(scenario, 1)
    for t, cfg in scenario.world.tables.items():
        assert list(w.row(t, 0)) == cfg.columns


# ---- vfs -----------------------------------------------------------------
@pytest.mark.parametrize("raw,expected", [
    ("/srv/nexacloud/../../etc/hostname", "/etc/hostname"),
    ("/../../../../etc/hostname", "/etc/hostname"),
    ("/etc//hostname", "/etc/hostname"),
    ("/etc/hostname\x00.png", "/etc/hostname"),
    ("\\etc\\hostname", "/etc/hostname"),
    ("/etc/./hostname", "/etc/hostname"),
])
def test_vfs_normalization_stays_virtual(raw, expected):
    assert normalize_path(raw) == expected


async def test_vfs_read_behaviour(rt, clock):
    rec = _session("s1", rt.worlds.seed_for_session("s1"), clock)
    await _persist(rt, rec)
    view = await rt.worlds.view_for(rec)
    assert await view.read_file("/etc/../etc/hostname") == "nexa-fin-app-01\n"
    with pytest.raises(VfsNotFound):
        view.vfs.read("/etc/shadow")
    with pytest.raises(VfsIsDirectory):
        view.vfs.read("/etc")
    assert "app.yaml" in view.vfs.listdir("/srv/nexacloud/config")
    log0, log0b, log1 = (view.vfs.read("/var/log/nexacloud/app.log", p) for p in (0, 0, 1))
    assert log0 == log0b != log1


async def test_config_file_consistent_and_registers_canaries(rt, clock):
    rec = _session("s2", rt.worlds.seed_for_session("s2"), clock)
    await _persist(rt, rec)
    view = await rt.worlds.view_for(rec)
    text1 = await view.read_file("/srv/nexacloud/config/app.yaml")
    text2 = await view.read_file("/srv/nexacloud/config/app.yaml")
    assert text1 == text2
    assert view.canary_value("db_password") in text1
    assert view.canary_value("db_password") in rt.worlds.known_canaries
    assert (await rt.canaries.get(view.canary_value("jwt_kid")))["session_id"] == "s2"
    # an entity referenced in the config exists in the service registry / host list
    assert "nexa-fin-db-01.nexacloud.internal" in text1


async def test_canaries_differ_per_session_but_world_is_shared(rt, clock):
    ra, rb = (_session(s, rt.worlds.seed_for_session(s), clock) for s in ("sa", "sb"))
    await _persist(rt, ra)
    await _persist(rt, rb)
    va, vb = await rt.worlds.view_for(ra), await rt.worlds.view_for(rb)
    assert va.canary_value("db_password") != vb.canary_value("db_password")
    ta = await va.read_file("/srv/nexacloud/config/app.yaml")
    tb = await vb.read_file("/srv/nexacloud/config/app.yaml")
    # shape-preserving: same structure/length class, only canary values differ
    assert len(ta.splitlines()) == len(tb.splitlines())
    assert va.base is vb.base
    # accounts overlay keeps column shape and only changes the canary account hash
    assert va.schema.columns("accounts") == vb.schema.columns("accounts")


async def test_view_survives_restart_via_deltas(rt, clock):
    rec = _session("s3", rt.worlds.seed_for_session("s3"), clock)
    await _persist(rt, rec)
    v1 = await rt.worlds.view_for(rec)
    await v1.record_delta("row", "ops_tickets:3", {"status": "closed"})
    fresh = WorldManager(rt.scenario, rt.clock, rt.bus, rt.facts, rt.deltas, rt.canaries)
    v2 = await fresh.view_for(rec)
    assert v2.schema.get_row("ops_tickets", 3)["status"] == "closed"
    assert v2.canary_value("api_key") == v1.canary_value("api_key")


# ---- schema store --------------------------------------------------------
def test_schema_select_paginates_stably(scenario):
    s = SchemaStore(BaseWorld(scenario, 1))
    p1 = s.select("reports", limit=10, offset=0, order_by="id")
    p2 = s.select("reports", limit=10, offset=10, order_by="id")
    assert [r["id"] for r in p1.rows] == list(range(1, 11))
    assert [r["id"] for r in p2.rows] == list(range(11, 21))
    assert p1.total == 240
    assert s.select("reports", limit=10_000).rows.__len__() == SchemaStore.MAX_LIMIT


def test_schema_errors(scenario):
    s = SchemaStore(BaseWorld(scenario, 1))
    with pytest.raises(UnknownTable):
        s.select("nope")
    with pytest.raises(UnknownColumn):
        s.select("reports", columns=["secret"])
    with pytest.raises(UnknownColumn):
        s.select("reports", order_by="zzz")


# ---- facts / iam / services / fsm ---------------------------------------
async def test_fact_ledger_first_writer_wins(rt, clock):
    rec = _session("s4", 1, clock)
    await _persist(rt, rec)
    ledger = FactLedger(rt.facts, "s4")
    assert await ledger.establish("host:db", "ip", "10.0.0.5", "tier2") == "10.0.0.5"
    assert await ledger.establish("host:db", "ip", "10.9.9.9", "tier3") == "10.0.0.5"
    reloaded = FactLedger(rt.facts, "s4")
    await reloaded.load()
    assert reloaded.peek("host:db", "ip") == "10.0.0.5"


def test_iam_roundtrip_and_failures():
    iam = VirtualIAM("secret-secret-secret-secret-secret!", "kid1", "sid1")
    tok = iam.issue_token("alice", 1, "viewer", ttl_seconds=60, now=1000)
    claims = iam.verify_token(tok, now=1010)
    assert (claims.sub, claims.role.value, claims.sid) == ("alice", "viewer", "sid1")
    with pytest.raises(TokenError):
        iam.verify_token(tok, now=2000)  # expired
    with pytest.raises(TokenError):
        VirtualIAM("other-other-other-other-other-other!", "kid1", "sid1").verify_token(
            tok, now=1010)  # wrong key
    assert VirtualIAM.can_access("ops_readonly", "viewer")
    assert not VirtualIAM.can_access("viewer", "ops_approval_required")


def test_service_registry_lookup_and_deterministic_miss(scenario):
    reg = ServiceRegistry(scenario.world.services)
    assert reg.lookup("CONFIG.nexacloud.internal", 8500).responder == "config_center"
    assert reg.lookup("example.org", 80) is None
    assert ServiceRegistry.miss_outcome(1, "example.org", 80) == \
        ServiceRegistry.miss_outcome(1, "example.org", 80)


def test_fsm_transitions_and_dormancy():
    f = EngagementFSM()
    assert f.fire(Trigger.TRIPWIRE) is S.TRIPWIRE_TRIGGERED
    assert f.fire(Trigger.DISCOVERY) is S.STAGE1_DISCOVERY
    assert f.fire(Trigger.CHAIN_INTERACTION) is S.STAGE2_INTERACTION
    assert f.fire(Trigger.IDLE) is S.DORMANT
    assert f.fire(Trigger.RESUME) is S.STAGE2_INTERACTION
    assert f.fire(Trigger.LOW_PRIV_ACCESS) is S.STAGE3_ESCALATION_LOOP
    assert f.fire(Trigger.CANARY_REUSE) is S.CANARY_REUSED
    assert EngagementFSM().fire(Trigger.IDLE) is S.SURFACE_RECON  # not eligible


async def test_phase4_canaries_are_deterministic_and_inert(rt, clock):
    from mirage.core.rng import DeterministicRNG
    from mirage.world.canaries import CANARY_SPECS, generate_canary

    new_names = (
        "graphql_token",
        "env_secret",
        "billing_receipt_token",
        "oauth_access_token",
        "audit_service_token",
        "xss_session_canary",
        "csrf_rotated_token",
    )
    rng_a1 = DeterministicRNG(101)
    rng_a2 = DeterministicRNG(101)
    rng_b = DeterministicRNG(202)
    for name in new_names:
        assert name in CANARY_SPECS
        val1 = generate_canary(rng_a1, name)
        val2 = generate_canary(rng_a2, name)
        val_other = generate_canary(rng_b, name)
        assert val1 == val2
        assert val1 != val_other
        assert val1.startswith("nx")

    rec = _session("s_p4_can", rt.worlds.seed_for_session("s_p4_can"), clock)
    await _persist(rt, rec)
    view = await rt.worlds.view_for(rec)
    tok = await view.issue_canary("graphql_token", "/api/v1/graphql")
    assert tok.startswith("nxgql_")
    assert tok in rt.worlds.known_canaries


async def test_phase5_canaries_are_deterministic_and_inert(rt, clock):
    from mirage.core.rng import DeterministicRNG
    from mirage.world.canaries import CANARY_SPECS, generate_canary

    expected_prefixes = {
        "diag_env_canary": "nxdiag_",
        "upload_ticket_canary": "nxupl_",
        "pref_state_canary": "nxpref_",
        "cors_api_key_canary": "nxcors_",
    }
    rng_a1 = DeterministicRNG(505)
    rng_a2 = DeterministicRNG(505)
    rng_b = DeterministicRNG(606)
    for name, prefix in expected_prefixes.items():
        assert name in CANARY_SPECS
        val1 = generate_canary(rng_a1, name)
        val2 = generate_canary(rng_a2, name)
        val_other = generate_canary(rng_b, name)
        assert val1 == val2
        assert val1 != val_other
        assert val1.startswith(prefix)

    rec = _session("s_p5_can", rt.worlds.seed_for_session("s_p5_can"), clock)
    await _persist(rt, rec)
    view = await rt.worlds.view_for(rec)
    tok = await view.issue_canary("diag_env_canary", "/api/v1/ops/diagnostics/ping")
    assert tok.startswith("nxdiag_")
    assert tok in rt.worlds.known_canaries


async def test_phase6_canaries_are_deterministic_and_inert(rt, clock):
    from mirage.core.rng import DeterministicRNG
    from mirage.world.canaries import CANARY_SPECS, generate_canary

    expected_prefixes = {
        "coupon_ledger_canary": "nxcoup_",
        "reset_flow_canary": "nxrst_",
        "proto_flag_canary": "nxproto_",
        "ws_stream_canary": "nxws_",
        "cache_route_canary": "nxproxy_",
        "redirect_state_canary": "nxredir_",
        "repo_snapshot_canary": "nxgit_",
        "assistant_context_canary": "nxai_",
    }
    rng_a1 = DeterministicRNG(707)
    rng_a2 = DeterministicRNG(707)
    rng_b = DeterministicRNG(808)
    for name, prefix in expected_prefixes.items():
        assert name in CANARY_SPECS
        val1 = generate_canary(rng_a1, name)
        val2 = generate_canary(rng_a2, name)
        val_other = generate_canary(rng_b, name)
        assert val1 == val2
        assert val1 != val_other
        assert val1.startswith(prefix)

    rec = _session("s_p6_can", rt.worlds.seed_for_session("s_p6_can"), clock)
    await _persist(rt, rec)
    view = await rt.worlds.view_for(rec)
    tok = await view.issue_canary("coupon_ledger_canary", "/api/v1/billing/coupons/redeem")
    assert tok.startswith("nxcoup_")
    assert tok in rt.worlds.known_canaries
