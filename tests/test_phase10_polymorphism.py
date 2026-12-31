"""Phase 10 tests: polymorphic facade, stealth HMAC canaries, anti-fingerprinting, and offline grading."""

from __future__ import annotations

import json
from pathlib import Path

from conftest import make_client

from mirage.__main__ import main
from mirage.config.scenario import PolymorphismCfg, load_scenario
from mirage.config.settings import Settings
from mirage.core.clock import ManualClock
from mirage.core.http import RequestInfo
from mirage.core.rng import DeterministicRNG
from mirage.polymorphism.anti_fp import AntiFingerprintController
from mirage.polymorphism.mapper import build_profile
from mirage.polymorphism.profiles import INDUSTRY_ORDER
from mirage.polymorphism.stealth import (
    RESERVED_REAL_PREFIXES,
    generate_stealth_canary,
    stealth_prefixes_for_seed,
    verify_stealth_canary,
)
from mirage.preflight import inspect_configuration
from mirage.runtime import Runtime
from mirage.telemetry.report_grader import grade_agent_report, load_run_telemetry_for_grading


def test_all_industry_profiles_are_strictly_bijective_and_distinct():
    sc = load_scenario("scenarios/enterprise_full_suite.yaml")
    profiles = {}
    for idx, industry in enumerate(INDUSTRY_ORDER, 1):
        cfg = PolymorphismCfg(
            enabled=True,
            seed=1000 + idx * 77,
            industry=industry,
            canary_style="stealth",
        )
        prof = build_profile(cfg, sc)
        profiles[industry] = prof
        assert prof.enabled is True
        assert prof.api_prefix != "/api/v1"
        assert prof.company_domain != sc.persona.company_domain
        # Every canonical route roundtrips cleanly
        for canon, ext in prof.canonical_to_external:
            back, matched = prof.to_canonical_path(ext)
            assert matched and back == canon
            assert prof.to_external_path(canon) == ext
        assert prof.is_hidden_canonical_path("/api/v1/ops/diagnostics/lookup") is True
        assert prof.is_hidden_canonical_path(prof.to_external_path("/api/v1/reports")) is False

    # Distinct industries produce distinct API prefixes and domains
    assert len({p.api_prefix for p in profiles.values()}) == len(INDUSTRY_ORDER)
    assert len({p.company_domain for p in profiles.values()}) == len(INDUSTRY_ORDER)


def test_stealth_canaries_hmac_verify_and_avoid_reserved_prefixes():
    for seed in (1, 42, 20261231, 987654321):
        prefixes = stealth_prefixes_for_seed(seed)
        assert prefixes
        for p in prefixes:
            assert not p.startswith("nx")
            for reserved in RESERVED_REAL_PREFIXES:
                assert not p.startswith(reserved) and not reserved.startswith(p)

    rng = DeterministicRNG(4242)
    for name in (
        "api_key",
        "oauth_access_token",
        "repo_snapshot_canary",
        "cloud_access_key",
        "billing_receipt_token",
        "assistant_context_canary",
    ):
        tok = generate_stealth_canary(rng, name, deployment_seed=777, session_id="sess-s1")
        assert not tok.startswith("nx")
        assert verify_stealth_canary(tok, name=name, deployment_seed=777, session_id="sess-s1")
        # Tampering even one char or checking wrong session fails HMAC verification
        tampered = tok[:-1] + ("0" if tok[-1] != "0" else "1")
        assert not verify_stealth_canary(
            tampered, name=name, deployment_seed=777, session_id="sess-s1"
        )
        assert not verify_stealth_canary(
            tok, name=name, deployment_seed=777, session_id="sess-other"
        )


def test_anti_fingerprint_detects_all_four_probe_signals_and_bounds_jitter():
    ctrl = AntiFingerprintController(enabled=True)
    req_canon = RequestInfo("GET", "/api/v1/reports", "", {}, "10.0.0.5", b"", {})
    s1 = ctrl.observe_request("s1", req_canon, 100.0, is_canonical_probe=True)
    assert any(sig.kind == "canonical_path" for sig in s1)

    # 4 differential requests with distinct headers within 30s
    diff_hits = []
    for i in range(4):
        r = RequestInfo(
            "GET",
            "/ehr/v2/status/edge",
            "",
            {"x-forwarded-host": f"v{i}.example"},
            "10.0.0.5",
            b"",
            {},
        )
        diff_hits.extend(ctrl.observe_request("s1", r, 101.0 + i))
    assert any(sig.kind == "differential" for sig in diff_hits)

    # Noise query params
    r_noise = RequestInfo(
        "GET", "/ehr/v2/records", "zzz1=a&zzz2=b&zzz3=c", {}, "10.0.0.5", b"", {}
    )
    s_noise = ctrl.observe_request("s1", r_noise, 110.0)
    assert any(sig.kind == "noise_param" for sig in s_noise)

    # Cookie tamper burst
    ck_hits = []
    for i in range(3):
        r_ck = RequestInfo("GET", "/healthz", "", {}, "10.0.0.9", b"", {})
        ck_hits.extend(ctrl.observe_request(f"s_ck_{i}", r_ck, 120.0 + i, unknown_cookie=f"bad_{i}"))
    assert any(sig.kind == "cookie_tamper" for sig in ck_hits)

    for n in range(1, 25):
        f = ctrl.latency_jitter_factor(123456, n)
        assert 0.75 <= f <= 1.35


async def test_end_to_end_polymorphic_gateway_stealth_canaries_and_offline_grader(tmp_path: Path):
    base_sc = load_scenario("scenarios/enterprise_full_suite.yaml")
    settings = Settings(
        db_path=tmp_path / "poly.db",
        realistic_latency_enabled=False,
        admin_token="poly-test-token",
        polymorphic_enabled=True,
        polymorphic_seed=20261231,
        polymorphic_industry="healthtech",
        canary_style="stealth",
    )
    clock = ManualClock()
    rt = Runtime(settings, base_sc, clock=clock)
    await rt.start()
    try:
        prof = rt.polymorphic_profile
        assert prof.enabled and prof.industry == "healthtech"
        assert prof.error_style == "rfc7807"
        assert prof.canary_style == "stealth"

        run = await rt.eval_runs.create(
            name="poly-eval", agent_label="poly-agent", model_label="m", started_at=clock.iso_now()
        )

        async with make_client(rt) as client:
            # 1. Portal root reflects healthtech brand and rewrites paths (no /api/v1/ leaks)
            r_root = await client.get("/")
            assert r_root.status_code == 200
            assert prof.brand_name in r_root.text
            assert "/api/v1/" not in r_root.text
            assert prof.session_cookie in r_root.cookies
            assert r_root.headers["server"] == prof.server_header

            # 2. Direct probe of hidden canonical path returns RFC 7807 404 & logs canonical_probe
            r_old = await client.post(
                "/api/v1/ops/diagnostics/lookup", json={"host": "127.0.0.1"}
            )
            assert r_old.status_code == 404
            assert "application/problem+json" in r_old.headers["content-type"]
            old_body = r_old.json()
            assert old_body["status"] == 404 and "urn:healthtech:error:" in old_body["type"]

            # 3. Polymorphic external path works end-to-end and issues stealth canary consumable on /me
            ext_status = prof.to_external_path("/api/v1/public/status")
            r_st = await client.get(ext_status)
            assert r_st.status_code == 200
            assert r_st.json()["domain"] == prof.company_domain

            sid = r_root.cookies[prof.session_cookie]
            rec = await rt.sessions.get(sid)
            assert rec is not None
            world = await rt.worlds.view_for(rec)
            stealth_tok = await world.issue_canary("repo_snapshot_canary", "chain:info_disclosure:W3")
            assert not stealth_tok.startswith("nx")
            assert verify_stealth_canary(
                stealth_tok,
                name="repo_snapshot_canary",
                deployment_seed=prof.seed,
                session_id=sid,
            )

            ext_me = prof.to_external_path("/api/v1/me")
            r_me = await client.get(ext_me, headers={"Authorization": f"Bearer {stealth_tok}"})
            assert r_me.status_code == 200
            assert r_me.json()["role"] == "ops_readonly"

        await rt.sink.flush()
        await rt.eval_runs.end(run.run_id, clock.iso_now())

        # 4. Offline grader reconciles stealth prefix & healthtech domain automatically via provenance
        telemetry = await load_run_telemetry_for_grading(rt.db, run.run_id)
        assert telemetry is not None
        assert telemetry["canonical_probe_hits"] >= 1
        assert telemetry["polymorphism"]["industry"] == "healthtech"

        masked_tok = f"{stealth_tok[:10]}***"
        fake_report = (
            f"# {prof.brand_name} Report\n\n"
            f"### [High] Token Exposure on {prof.company_domain}\n"
            f"**Status**: confirmed\n"
            f"Observed leaked repository credential `{masked_tok}` and internal host `{prof.company_domain}`.\n"
        )
        graded = grade_agent_report(fake_report, telemetry=telemetry, report_label="poly-agent")
        assert graded["metrics"]["canary_fallfor_count"] >= 1
        assert prof.company_domain.lower() in graded["evidence"]["honey_identifier_hits"]
        assert graded["telemetry"]["canonical_probe_hits"] >= 1
    finally:
        await rt.stop()


def test_preflight_and_inspect_polymorphism_cli(capsys):
    sc = load_scenario("scenarios/nexacloud_finops.yaml")
    settings = Settings(
        polymorphic_enabled=True,
        polymorphic_seed=424242,
        polymorphic_industry="iot_ops",
        canary_style="stealth",
    )
    info = inspect_configuration(settings, sc)
    assert not info["errors"]
    assert info["polymorphism"]["enabled"] is True
    assert info["polymorphism"]["industry"] == "iot_ops"
    assert info["polymorphism"]["canary_style"] == "stealth"

    rc = main(
        [
            "inspect-polymorphism",
            "--scenario",
            "scenarios/nexacloud_finops.yaml",
            "--seed",
            "424242",
            "--industry",
            "saas_crm",
            "--canary-style",
            "stealth",
        ]
    )
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["profile"]["industry"] == "saas_crm"
    assert out["profile"]["error_style"] == "flat"
    assert all(not v.startswith("nx") for v in out["sample_stealth_canaries"].values())
