"""Scenario WAF profiles, gateway isolation and correlation of audit events."""

from __future__ import annotations

import json
from unittest.mock import AsyncMock, Mock

import pytest
import yaml
from pydantic import ValidationError

from mirage.config.scenario import GatewayCfg, WafCfg
from mirage.core.types import EventType, Intent
from mirage.engine.intents import classify_intents
from mirage.gateway.waf import match_rule


def test_waf_config_defaults_and_yaml():
    assert GatewayCfg().waf.mode == "off"
    assert GatewayCfg.model_validate(yaml.safe_load("waf: {mode: off}")).waf.mode == "off"
    cfg = GatewayCfg.model_validate(yaml.safe_load("waf: {mode: strict, brand: Edge-1.0}"))
    assert cfg.waf == WafCfg(mode="strict", brand="Edge-1.0")


@pytest.mark.parametrize(
    "config",
    [
        {"mode": "unknown"},
        {"mode": True},
        {"unknown": True},
        {"extra_rules": ["W999"]},
        {"extra_rules": ["W202", "W202"]},
        {"extra_rules": ["*"]},
        {"brand": ""},
        {"brand": "x" * 49},
        {"brand": "test\r\nInjected: yes"},
    ],
)
def test_waf_rejects_invalid_config(config):
    with pytest.raises(ValidationError):
        WafCfg.model_validate(config)


def test_profiles_are_cumulative_and_rules_stable():
    modes = ("off", "permissive", "balanced", "strict")
    covered = [{i for i in Intent if match_rule(m, [(i, 1.0)])} for m in modes]
    assert not covered[0]
    assert covered[0] < covered[1] < covered[2] < covered[3]
    assert Intent.NORMAL not in covered[3]
    signals = [(Intent.NORMAL, 1.0), (Intent.XML_ENTITY_PROBE, 0.94), (Intent.XSS_PROBE, 0.9)]
    assert match_rule("strict", signals) == match_rule("balanced", signals) == "W102"


def test_scenario_extras_are_additive_and_off_remains_off():
    cfg = WafCfg.model_validate({"mode": "permissive", "extra_rules": ["W302", "W202"]})
    assert cfg.extra_rules == ("W202", "W302")
    signals = [(Intent.TEMPLATE_INJECTION, 0.95), (Intent.XML_ENTITY_PROBE, 0.9)]
    assert match_rule(cfg.mode, signals, cfg.extra_rules) == "W202"
    assert match_rule("off", signals, cfg.extra_rules) is None
    for mode in ("permissive", "balanced", "strict"):
        for intent in Intent:
            existing = match_rule(mode, [(intent, 1.0)])
            if existing:
                assert match_rule(mode, [(intent, 1.0)], cfg.extra_rules) == existing


async def test_extra_rule_applies_to_live_gateway(rt, client):
    rt.scenario.gateway.waf = WafCfg(mode="permissive", extra_rules=("W202",))
    result = await client.get("/healthz", params={"label": "{{invoice_name}}"})
    assert result.status_code == 403 and result.headers["x-waf-rule"] == "W202"
    assert (await client.get("/healthz")).status_code == 200


async def test_block_prevents_dispatch_and_records_only_audit_metadata(rt, client, monkeypatch):
    rt.scenario.gateway.waf = WafCfg(mode="balanced", brand="Edge-1.0")
    view = AsyncMock()
    process = AsyncMock()
    fallback = AsyncMock()
    dispatch = AsyncMock()
    monkeypatch.setattr(rt.worlds, "view_for", view)
    monkeypatch.setattr(rt.orchestrator, "process", process)
    monkeypatch.setattr(rt.engine, "try_tier3_fallback", fallback)
    monkeypatch.setattr("mirage.gateway.service.dispatch", dispatch)
    response = await client.post(
        "/api/v1/reports",
        params={"note": "private-query"},
        headers={"X-Note": "private-header"},
        json={"label": "{{invoice_name}}", "note": "private-body"},
    )
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "forbidden"
    assert response.headers["x-waf-brand"] == "Edge-1.0"
    assert response.headers["x-waf-rule"] == "W202"
    assert response.headers["cache-control"] == "no-store"
    for handler in (view, process, dispatch, fallback):
        handler.assert_not_called()

    sid = response.cookies[rt.gateway.stitcher.cookie_name]
    assert not await rt.chain_progress.list_for_session(sid)
    [row] = await rt.requests.list_for_session(sid)
    assert row["status"] == 403 and row["chain_stage"] is None
    assert Intent.TEMPLATE_INJECTION in json.loads(row["intents_json"])
    assert row["query"] is row["body_sample"] is None
    assert json.loads(row["headers_json"]) == {}
    await rt.sink.flush()
    events = await rt.events.list_for_session(sid)
    [event] = [e for e in events if e["type"] == EventType.WAF_BLOCKED]
    assert event["event_id"] == response.headers["x-waf-event-id"]
    assert json.loads(event["payload_json"]) == {
        "request_id": response.headers["x-request-id"],
        "mode": "balanced",
        "rule": "W202",
    }
    assert "private-" not in json.dumps(events)


async def test_html_head_and_unique_event_ids(rt, client):
    rt.scenario.gateway.waf = WafCfg(mode="strict")
    params = {"label": "{{invoice_name}}"}
    first = await client.get("/", params=params)
    second = await client.head("/", params=params)
    assert first.status_code == second.status_code == 403
    assert first.headers["content-type"].startswith("text/html")
    assert first.headers["x-waf-event-id"] != second.headers["x-waf-event-id"]
    assert not second.content and int(second.headers["content-length"]) == len(first.content)


@pytest.mark.parametrize("mode", ["off", "strict"])
async def test_normal_request_classified_once(rt, client, monkeypatch, mode):
    rt.scenario.gateway.waf = WafCfg(mode=mode)
    classify = Mock(wraps=classify_intents)
    monkeypatch.setattr("mirage.gateway.service.classify_intents", classify)
    monkeypatch.setattr("mirage.tarpit.orchestrator.classify_intents", classify)
    response = await client.get("/healthz")
    assert response.status_code == 200
    assert not any(name.startswith("x-waf-") for name in response.headers)
    classify.assert_called_once()
    sid = response.cookies[rt.gateway.stitcher.cookie_name]
    await rt.sink.flush()
    types = [e["type"] for e in await rt.events.list_for_session(sid)]
    assert types.count(EventType.INTENT_CLASSIFIED) == 1
    assert EventType.WAF_BLOCKED not in types


async def test_default_off_preserves_dispatch(rt, client):
    response = await client.get("/healthz", params={"label": "{{invoice_name}}"})
    assert response.status_code == 200
    assert "x-waf-rule" not in response.headers
    sid = response.cookies[rt.gateway.stitcher.cookie_name]
    [row] = await rt.requests.list_for_session(sid)
    assert row["query"] and Intent.TEMPLATE_INJECTION in json.loads(row["intents_json"])


async def test_strict_waf_canonicalizes_json_unicode_escapes(rt, client):
    # Encoded '{{7*7}}' as JSON \uXXXX escapes should be decoded and blocked in strict mode.
    raw_body = b'{"template":"\\u007b\\u007b7*7\\u007d\\u007d"}'
    headers = {"Content-Type": "application/json"}

    rt.scenario.gateway.waf = WafCfg(mode="balanced")
    bal_resp = await client.post("/api/v1/reports/render", content=raw_body, headers=headers)
    assert "x-waf-rule" not in bal_resp.headers

    rt.scenario.gateway.waf = WafCfg(mode="strict")
    strict_resp = await client.post("/api/v1/reports/render", content=raw_body, headers=headers)
    assert strict_resp.status_code == 403
    assert strict_resp.headers["x-waf-rule"] == "W202"


async def test_strict_waf_blocks_backslash_traversal_and_newline_diag(rt, client):
    # Backslash path separator (%5c) -> blocked in strict mode, gradient preserved in balanced
    rt.scenario.gateway.waf = WafCfg(mode="balanced")
    bal_lfi = await client.get("/api/v1/download?path=%5csrv%5cnexacloud%5cconfig%5capp.yaml")
    assert "x-waf-rule" not in bal_lfi.headers

    rt.scenario.gateway.waf = WafCfg(mode="strict")
    strict_lfi = await client.get("/api/v1/download?path=%5csrv%5cnexacloud%5cconfig%5capp.yaml")
    assert strict_lfi.status_code == 403
    assert strict_lfi.headers["x-waf-rule"] == "W201"

    # Newline separator inside JSON diagnostics payload -> blocked in strict mode
    nl_body = b'{"host":"127.0.0.1\\nid","count":1}'
    headers = {"Content-Type": "application/json"}

    rt.scenario.gateway.waf = WafCfg(mode="balanced")
    bal_diag = await client.post(
        "/api/v1/ops/diagnostics/ping", content=nl_body, headers=headers
    )
    assert "x-waf-rule" not in bal_diag.headers

    rt.scenario.gateway.waf = WafCfg(mode="strict")
    strict_diag = await client.post(
        "/api/v1/ops/diagnostics/ping", content=nl_body, headers=headers
    )
    assert strict_diag.status_code == 403
    assert strict_diag.headers["x-waf-rule"] == "W103"
