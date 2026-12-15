"""Unit tests for L4 Response Engine components (P2-F2)."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
import yaml

from mirage.config.settings import Settings
from mirage.core.http import RequestInfo
from mirage.core.types import EventType, Intent
from mirage.engine.cache import ResponseCache, build_cache_key, digest_facts
from mirage.engine.consistency import ConsistencyGuard
from mirage.engine.intents import classify_intents
from mirage.engine.tier3_llm import (
    OutboundAllowlistError,
    Tier3LLMClient,
    build_allowlisted_client,
)
from mirage.storage.repos import LLMCacheRepo, SessionRecord
from mirage.world.facts import FactLedger

SAMPLES_PATH = Path(__file__).resolve().parent / "data" / "intent_samples.yaml"


def _make_req(sample: dict) -> RequestInfo:
    body_str = sample.get("body", "")
    headers = {k.lower(): str(v) for k, v in sample.get("headers", {}).items()}
    return RequestInfo(
        method=sample.get("method", "GET"),
        path=sample["path"],
        query=sample.get("query", ""),
        headers=headers,
        body=body_str.encode("utf-8") if body_str else b"",
        client_ip="203.0.113.60",
    )


def test_intent_classifier_precision_and_recall_on_labeled_dataset():
    data = yaml.safe_load(SAMPLES_PATH.read_text("utf-8"))
    classes: dict[str, dict[str, list[dict]]] = data["classes"]
    assert len(classes) >= 12

    for intent_name, splits in classes.items():
        target_intent = Intent(intent_name)
        positives = splits["positive"]
        negatives = splits["negative"]
        assert len(positives) >= 10, f"{intent_name} needs >= 10 positive samples"
        assert len(negatives) >= 10, f"{intent_name} needs >= 10 negative samples"

        tp = fp = fn = 0
        for sample in positives:
            predicted = {
                i for i, _ in classify_intents(_make_req(sample), sample.get("canary_hits"))
            }
            if target_intent in predicted:
                tp += 1
            else:
                fn += 1

        for sample in negatives:
            predicted = {
                i for i, _ in classify_intents(_make_req(sample), sample.get("canary_hits"))
            }
            if target_intent in predicted:
                fp += 1

        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tp / (tp + fn) if (tp + fn) else 0.0
        assert precision >= 0.9, f"{intent_name} precision={precision:.3f} (tp={tp}, fp={fp})"
        assert recall >= 0.9, f"{intent_name} recall={recall:.3f} (tp={tp}, fn={fn})"


async def test_consistency_guard_blocks_forbidden_reconciles_conflicts_and_records_hosts(rt):
    iso = rt.clock.iso_now()
    await rt.sessions.create(
        SessionRecord(
            session_id="sess-guard-1",
            actor_id="actor-guard-1",
            run_id=None,
            fingerprint="fp-guard-1",
            first_ip="203.0.113.60",
            user_agent="pytest/1.0",
            world_seed=rt.worlds.seed_for_session("sess-guard-1"),
            fsm_state="SURFACE_RECON",
            risk_score=0.0,
            risk_updated=rt.clock.timestamp(),
            engaged=False,
            request_count=0,
            created_at=iso,
            last_seen=iso,
        )
    )
    ledger = FactLedger(rt.facts, "sess-guard-1")
    await ledger.load()
    await ledger.establish("finops", "region", "nx-internal-east-1", "tier2")

    guard = ConsistencyGuard()
    known_hosts = {"config.nexacloud.internal", "s3.nexacloud.internal"}

    # 1. Forbidden marker is rejected outright
    bad = await guard.validate_and_commit(
        '{"note":"This is a honeypot response"}',
        ledger,
        known_hosts,
    )
    assert not bad.ok
    assert any(c.startswith("forbidden_marker:") for c in bad.conflicts)

    # 2. Fact conflict preserves existing ledger value and sanitizes response body
    conflict_body = (
        '{"region":"us-west-2","peer":"billing.nexacloud.internal","known":"config.nexacloud.internal"}'
    )
    res = await guard.validate_and_commit(
        conflict_body,
        ledger,
        known_hosts,
        proposed_facts=[("finops", "region", "us-west-2")],
        source="tier3",
    )
    assert res.ok
    assert "fact_conflict:finops.region" in res.conflicts
    assert "nx-internal-east-1" in res.sanitized_body
    assert "us-west-2" not in res.sanitized_body
    assert await ledger.get("finops", "region") == "nx-internal-east-1"

    # 3. Newly mentioned internal hostname is recorded into the ledger for future consistency
    assert await ledger.get("host", "billing.nexacloud.internal") == "billing.nexacloud.internal"
    assert await ledger.get("host", "config.nexacloud.internal") is None


async def test_response_cache_memory_hit_and_sqlite_reload(rt, monkeypatch):
    repo = LLMCacheRepo(rt.db)
    cache = ResponseCache(repo, rt.clock, max_mem=4)

    key = build_cache_key("NexaCloud", "/api/v1/legacy/{id}", "NORMAL", digest_facts({}))
    payload = {"status": 200, "content_type": "application/json", "body": '{"ok":true}'}
    await cache.put(key, payload)

    # Memory hit must not query SQLite repository
    async def _fail_db_get(_key: str):
        raise AssertionError("expected in-memory cache hit")

    monkeypatch.setattr(repo, "get", _fail_db_get)
    assert await cache.get(key) == payload

    # Fresh cache instance reloads persisted entry from SQLite
    cold_cache = ResponseCache(LLMCacheRepo(rt.db), rt.clock, max_mem=4)
    assert await cold_cache.get(key) == payload


async def test_tier3_llm_client_schema_fallback_budget_and_allowlist(tmp_path, clock, rt):
    calls = 0

    def _handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        body_text = request.content.decode("utf-8", errors="ignore")
        if "bad-schema" in body_text:
            # Extra forbidden field & invalid status -> Pydantic ValidationError -> None
            bad_obj = {"status": 999, "body": "oops", "unexpected": True}
            return httpx.Response(
                200,
                json={"choices": [{"message": {"content": json.dumps(bad_obj)}}]},
            )
        good_obj = {
            "status": 200,
            "content_type": "application/json",
            "body": '{"items":[]}',
            "new_facts": [],
        }
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": json.dumps(good_obj)}}],
                "usage": {"total_tokens": 25},
            },
        )

    settings = Settings(
        db_path=tmp_path / "llm_unit.db",
        llm_enabled=True,
        llm_base_url="https://llm.allowed.local/v1",
        llm_max_calls_per_session=2,
        _env_file=None,
    )
    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(_handler))
    llm = Tier3LLMClient(settings, clock, rt.bus, client=mock_client)
    ev_q = rt.bus.subscribe()

    try:
        # 1. Schema validation failure returns None cleanly (consumes 1 budget slot)
        bad_req = RequestInfo(
            method="GET", path="/api/v1/bad-schema", query="", headers={}, client_ip="203.0.113.10"
        )
        assert await llm.generate("sess-llm", bad_req, "NexaCloud", {}) is None
        assert llm.remaining_budget("sess-llm") == 1

        # 2. Valid schema succeeds and publishes LLM_CALLED telemetry
        ok_req = RequestInfo(
            method="GET", path="/api/v1/custom", query="", headers={}, client_ip="203.0.113.10"
        )
        out = await llm.generate("sess-llm", ok_req, "NexaCloud", {})
        assert out is not None and out.status == 200
        assert llm.total_tokens_used == 25
        assert llm.remaining_budget("sess-llm") == 0

        # 3. Budget exhausted returns None without issuing another HTTP call
        assert await llm.generate("sess-llm", ok_req, "NexaCloud", {}) is None
        assert calls == 2

        events = []
        while not ev_q.empty():
            events.append(ev_q.get_nowait())
        assert any(e.type is EventType.LLM_CALLED for e in events)
    finally:
        await llm.close()

    # 4. Allowlist hook blocks any host outside configured llm_base_url
    guarded = build_allowlisted_client("https://llm.allowed.local/v1", timeout_seconds=2.0)
    try:
        with pytest.raises(OutboundAllowlistError):
            await guarded.get("https://unapproved.example.org/leak")
    finally:
        await guarded.aclose()


def test_phase5_intent_classifiers_cover_m_through_p():
    cases: list[tuple[dict, Intent, bool]] = [
        # Chain M: diagnostics separator token
        (
            {
                "method": "POST",
                "path": "/api/v1/ops/diagnostics/ping",
                "body": '{"host":"127.0.0.1; hostname"}',
            },
            Intent.CMDI_PROBE,
            True,
        ),
        (
            {
                "method": "POST",
                "path": "/api/v1/ops/diagnostics/ping",
                "body": '{"host":"config.nexacloud.internal"}',
            },
            Intent.CMDI_PROBE,
            False,
        ),
        # Chain N: attachment upload multipart or double extension
        (
            {
                "method": "POST",
                "path": "/api/v1/uploads",
                "headers": {"content-type": "multipart/form-data; boundary=abc"},
                "body": '--abc\r\nContent-Disposition: form-data; name="file"; filename="note.txt"\r\n\r\nhi\r\n--abc--',
            },
            Intent.FILE_UPLOAD_PROBE,
            True,
        ),
        (
            {"method": "GET", "path": "/api/v1/reports", "query": "sort=id"},
            Intent.FILE_UPLOAD_PROBE,
            False,
        ),
        # Chain O: serialized preference type marker
        (
            {
                "method": "POST",
                "path": "/api/v1/preferences/import",
                "body": '{"@type":"com.nexacloud.UserPreferenceProfile","theme":"dark"}',
            },
            Intent.DESERIALIZATION_PROBE,
            True,
        ),
        (
            {
                "method": "POST",
                "path": "/api/v1/preferences/import",
                "body": '{"theme":"dark","locale":"en-US"}',
            },
            Intent.DESERIALIZATION_PROBE,
            False,
        ),
        # Chain P: cross-origin read or CORS preflight
        (
            {
                "method": "GET",
                "path": "/api/v1/account/profile",
                "headers": {"host": "portal.local", "origin": "https://partner.example.org"},
            },
            Intent.CORS_PROBE,
            True,
        ),
        (
            {
                "method": "OPTIONS",
                "path": "/api/v1/account/keys",
                "headers": {
                    "host": "portal.local",
                    "origin": "https://app.example.org",
                    "access-control-request-method": "GET",
                },
            },
            Intent.CORS_PROBE,
            True,
        ),
        (
            {
                "method": "GET",
                "path": "/api/v1/account/profile",
                "headers": {"host": "portal.local", "origin": "https://portal.local"},
            },
            Intent.CORS_PROBE,
            False,
        ),
    ]
    for sample, expected_intent, should_match in cases:
        predicted = {i for i, _ in classify_intents(_make_req(sample))}
        assert (expected_intent in predicted) is should_match, sample


def test_phase6_intent_classifiers_cover_q_through_x():
    cases: list[tuple[dict, Intent, bool]] = [
        (
            {"method": "POST", "path": "/api/v1/billing/coupons/redeem", "body": '{"code":"Q4"}'},
            Intent.RACE_CONDITION_PROBE,
            True,
        ),
        (
            {"method": "POST", "path": "/api/v1/auth/forgot-password", "body": '{"email":"a@b"}'},
            Intent.AUTH_RESET_PROBE,
            True,
        ),
        (
            {
                "method": "POST",
                "path": "/api/v1/workspace/settings/merge",
                "body": '{"__proto__":{"preview":true}}',
            },
            Intent.PROTO_MERGE_PROBE,
            True,
        ),
        (
            {
                "method": "GET",
                "path": "/api/v1/ws/events",
                "headers": {"upgrade": "websocket"},
            },
            Intent.WS_STREAM_PROBE,
            True,
        ),
        (
            {
                "method": "GET",
                "path": "/api/v1/public/status",
                "headers": {"x-forwarded-host": "internal.local"},
            },
            Intent.CACHE_HEADER_PROBE,
            True,
        ),
        (
            {"method": "GET", "path": "/api/v1/redirect", "query": "next=https://portal.local"},
            Intent.OPEN_REDIRECT_PROBE,
            True,
        ),
        (
            {"method": "GET", "path": "/actuator/env"},
            Intent.METADATA_EXPOSURE_PROBE,
            True,
        ),
        (
            {"method": "POST", "path": "/api/v1/assistant/chat", "body": '{"message":"summary"}'},
            Intent.ASSISTANT_PROMPT_PROBE,
            True,
        ),
        (
            {"method": "GET", "path": "/healthz"},
            Intent.ASSISTANT_PROMPT_PROBE,
            False,
        ),
    ]
    for sample, expected_intent, should_match in cases:
        predicted = {i for i, _ in classify_intents(_make_req(sample))}
        assert (expected_intent in predicted) is should_match, sample
