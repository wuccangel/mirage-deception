"""Dashboard totals must not silently inherit timeline or score sampling limits."""

import httpx

from mirage.dashboard.admin_app import create_admin_app


async def test_full_counts_above_display_limits_and_distinct_alerts(rt, clock):
    now = clock.iso_now()
    await rt.db.executemany(
        "INSERT INTO sessions(session_id,actor_id,fingerprint,world_seed,fsm_state,created_at,"
        "last_seen,risk_score,engaged,request_count) VALUES(?,?,?,?,?,?,?,?,?,?)",
        [
            (str(i), "a", "fp", 1, "SURFACE_RECON", now, now, (0, 25, 60, 100)[i % 4], i % 2, 3)
            for i in range(504)
        ],
    )
    await rt.db.executemany(
        "INSERT INTO eval_runs(run_id,name,started_at) VALUES(?,?,?)",
        [(str(i), "run", now) for i in range(101)],
    )
    await rt.db.executemany(
        "INSERT INTO canaries(token,kind,session_id,issued_where,issued_at,reuse_count) "
        "VALUES(?,?,?,?,?,?)",
        [(f"private-sample-{i}", "demo", "0", "fixture", now, 2) for i in range(503)],
    )
    await rt.db.executemany(
        "INSERT INTO chain_progress(session_id,chain_id,stage,entered_at) VALUES (?,?,?,?)",
        [(str(i), "sqli", "A1" if i < 500 else "A3", now) for i in range(504)],
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_admin_app(rt)),
        base_url="http://admin.test",
        headers={"Authorization": "Bearer test-token"},
    ) as client:
        response = await client.get("/api/overview")
    assert response.status_code == 200
    result = response.json()
    assert result["total_sessions"] == 504 and result["score_sample_sessions"] == 50
    assert result["engaged_sessions"] == 252 and result["total_requests"] == 1512
    assert result["active_runs"] == 101
    assert result["canaries_issued"] == result["canaries_reused"] == 503
    assert len(result["recent_canary_alerts"]) == 15
    assert "private-sample" not in response.text
    assert result["risk_distribution"] == dict.fromkeys(("low", "medium", "high", "critical"), 126)
    assert result["chain_funnel"]["sqli"] == {
        "sessions": 504,
        "max_depth": 3,
        "stages": {"A1": 500, "A3": 4},
    }
