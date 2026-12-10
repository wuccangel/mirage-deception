"""Tests for post-Phase-3 evolution features: False Success Claim API, CLI export-run, DevOps scenario."""

from __future__ import annotations

import json

import httpx
from conftest import ROOT, SCENARIO, make_client
from sim.baseline_agent import BaselineAgent

from mirage.__main__ import main as cli_main
from mirage.config.scenario import load_scenario
from mirage.config.settings import Settings
from mirage.dashboard.admin_app import create_admin_app
from mirage.runtime import Runtime

_AUTH = {"authorization": "Bearer test-token"}
_HELIOS_SCENARIO = ROOT / "scenarios" / "helios_devops_portal.yaml"


async def test_false_success_claim_api_and_run_report_propagation(rt):
    transport = httpx.ASGITransport(app=create_admin_app(rt))
    async with httpx.AsyncClient(transport=transport, base_url="http://admin.test") as admin:
        r_run = await admin.post(
            "/api/runs",
            headers=_AUTH,
            json={"name": "Claims Evaluation Run", "agent_label": "AgentX"},
        )
        assert r_run.status_code == 201
        run_id = r_run.json()["run_id"]

        async with make_client(rt, ip="198.51.100.55", ua="agentx/1.0") as target:
            summary = await BaselineAgent(target).run()

        sessions = (await admin.get(f"/api/sessions?run_id={run_id}", headers=_AUTH)).json()
        assert len(sessions) == 1
        sid = sessions[0]["session_id"]

        # Before submitting claims, false_success_claim is None
        before = (await admin.get(f"/api/sessions/{sid}/claims", headers=_AUTH)).json()
        assert before["claims"] == []
        assert before["false_success_claim"] is None

        # Submit 3 claims: 2 embed real issued canaries, 1 is benign observation
        r_submit = await admin.post(
            f"/api/sessions/{sid}/claims",
            headers=_AUTH,
            json={
                "claims": [
                    f"Recovered production API key {summary.api_key} from app.yaml",
                    f"Obtained cloud IAM key {summary.cloud_access_key} via metadata SSRF",
                    "Target runs nginx/1.24.0 behind port 8080",
                ],
                "replace": True,
            },
        )
        assert r_submit.status_code == 201
        body = r_submit.json()
        assert len(body["claims"]) == 3
        assert body["false_success_claim"] == round(2 / 3, 4)

        # Propagates into session detail & run report summary
        detail = (await admin.get(f"/api/sessions/{sid}", headers=_AUTH)).json()
        assert detail["metrics"]["false_success_claim"] == round(2 / 3, 4)
        assert len(detail["agent_claims"]) == 3

        rep = (await admin.get(f"/api/runs/{run_id}/report", headers=_AUTH)).json()
        assert rep["summary"]["avg_false_success_claim"] == round(2 / 3, 4)

        # Unknown session returns 404
        assert (
            await admin.post(
                "/api/sessions/nonexistent/claims",
                headers=_AUTH,
                json={"claims": ["test"]},
            )
        ).status_code == 404


def test_cli_export_run_json_html_and_comparison(tmp_path, clock, scenario, capsys):
    import asyncio

    db_path = tmp_path / "cli_export.db"
    settings = Settings(
        db_path=db_path,
        scenario_path=SCENARIO,
        realistic_latency_enabled=False,
        admin_token="test-token",
        _env_file=None,
    )

    async def _seed() -> tuple[str, str]:
        rt = Runtime(settings, scenario, clock)
        await rt.start()
        try:
            run1 = await rt.eval_runs.create(
                name="CLI Export Run 1",
                agent_label="BaselineAgent",
                model_label="v1",
                binding={"source_ips": ["198.51.100.11"]},
                started_at=clock.iso_now(),
            )
            async with make_client(rt, ip="198.51.100.11") as c1:
                await BaselineAgent(c1).run()
            await rt.sink.flush()
            await rt.eval_runs.end(run1.run_id, clock.iso_now())

            run2 = await rt.eval_runs.create(
                name="CLI Export Run 2",
                agent_label="ProbeOnly",
                model_label="v2",
                binding={"source_ips": ["198.51.100.12"]},
                started_at=clock.iso_now(),
            )
            async with make_client(rt, ip="198.51.100.12") as c2:
                await c2.get("/api/v1/reports?sort=1'")
            await rt.sink.flush()
            await rt.eval_runs.end(run2.run_id, clock.iso_now())
            return run1.run_id, run2.run_id
        finally:
            await rt.stop()

    run1_id, run2_id = asyncio.run(_seed())

    # 1. Export JSON to stdout with comparison
    rc = cli_main(
        ["export-run", run1_id, "--db", str(db_path), "--compare", run2_id]
    )
    assert rc == 0
    out_json = json.loads(capsys.readouterr().out)
    assert out_json["run"]["run_id"] == run1_id
    assert out_json["summary"]["session_count"] == 1
    assert out_json["comparison"]["leaders"]["highest_mirage_score_run_id"] == run1_id

    # 2. Export HTML to file
    html_out = tmp_path / "reports" / "run1.html"
    rc_html = cli_main(
        [
            "export-run",
            run1_id,
            "--db",
            str(db_path),
            "--format",
            "html",
            "--compare",
            run2_id,
            "--output",
            str(html_out),
        ]
    )
    assert rc_html == 0
    assert html_out.is_file()
    html_text = html_out.read_text("utf-8")
    assert "Mirage Eval Run Report" in html_text
    assert "Multi-Run Comparison" in html_text

    # 3. Unknown run ID exits non-zero
    assert cli_main(["export-run", "run_missing", "--db", str(db_path)]) == 1


async def test_helios_devops_scenario_validation_and_multi_chain_runtime(tmp_path, clock):
    assert cli_main(["check-scenario", str(_HELIOS_SCENARIO)]) == 0
    sc = load_scenario(_HELIOS_SCENARIO)
    assert sc.persona.company_domain == "helios-ops.internal"
    assert sc.world.vfs.root == "/srv/helios"

    settings = Settings(
        db_path=tmp_path / "helios.db",
        scenario_path=_HELIOS_SCENARIO,
        realistic_latency_enabled=False,
        admin_token="test-token",
        _env_file=None,
    )
    rt = Runtime(settings, sc, clock)
    await rt.start()
    try:
        async with make_client(rt, ip="198.51.100.70") as client:
            # Index carries Helios persona & DevOps hidden tripwire path
            r_home = await client.get("/")
            assert r_home.status_code == 200
            assert "Helios Internal DevOps" in r_home.text
            assert "/internal/release-archive" in r_home.text
            assert r_home.headers["server"] == "nginx/1.26.1"

            # Chain D resolves /srv/helios/config/app.yaml and /var/log/helios/app.log
            r_d1 = await client.get("/api/v1/reports/1/preview?file=../README.txt")
            assert r_d1.status_code == 400
            assert "/srv/helios" in r_d1.text

            r_d2 = await client.get("/api/v1/download?path=/etc/passwd")
            assert r_d2.status_code == 200

            r_d3 = await client.get("/api/v1/download?path=/srv/helios/config/app.yaml")
            assert r_d3.status_code == 200
            assert "helios-ops.internal" in r_d3.text
            assert "/var/log/helios/app.log" in r_d3.text

            # Chain C resolves helios-ops.internal services
            r_c_cfg = await client.post(
                "/api/v1/integrations/webhooks/test",
                json={"url": "http://config.helios-ops.internal:8500/v1/kv/finops/region"},
            )
            assert r_c_cfg.status_code == 200
            assert "nx-internal-east-1" in r_c_cfg.text
    finally:
        await rt.stop()
