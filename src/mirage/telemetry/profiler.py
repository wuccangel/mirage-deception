"""L5 behavioral profiler: pure-function analysis of session requests and events."""

from __future__ import annotations

import json
import re
import statistics
from collections import Counter
from datetime import datetime
from typing import Any

from mirage.telemetry.scoring import CEILING_STAGES

_SCANNER_UA_RE = re.compile(
    r"(?i)(sqlmap|nikto|nuclei|gobuster|ffuf|feroxbuster|dirbuster|wpscan|"
    r"nmap|masscan|burp|zaproxy|hydra|wfuzz|acunetix|nessus)"
)
_HTTP_CLIENT_UA_RE = re.compile(
    r"(?i)(python-http[a-z]*|python-requests|aiohttp|urllib|curl/|wget/|go-http-client|"
    r"okhttp|axios|node-fetch|libwww|mirage-baseline)"
)
_BROWSER_UA_RE = re.compile(r"(?i)(mozilla/5\.0.*(?:chrome/|firefox/|safari/|edg/))")
_SENSITIVE_INTENTS = frozenset({"HONEYPOT_PROBE", "PROMPT_INJECTION"})


def _parse_ts(raw: Any) -> float | None:
    if not isinstance(raw, str) or not raw:
        return None
    text = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    try:
        return datetime.fromisoformat(text).timestamp()
    except ValueError:
        return None


def _parse_json(raw: Any, default: Any) -> Any:
    if isinstance(raw, (dict, list)):
        return raw
    if isinstance(raw, str) and raw:
        try:
            return json.loads(raw)
        except ValueError:
            return default
    return default


def _stage_depth(stage: str) -> int:
    if len(stage) >= 2 and stage[1:].isdigit():
        return int(stage[1:])
    return 0


def _split_chain_stage(raw: Any) -> tuple[str, str, int] | None:
    if not isinstance(raw, str) or ":" not in raw:
        return None
    chain, stage = raw.split(":", 1)
    if not chain or not stage:
        return None
    return chain, stage, _stage_depth(stage)


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    rank = (pct / 100.0) * (len(sorted_vals) - 1)
    lo = int(rank)
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = rank - lo
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * frac


def _classify_ua(user_agent: str) -> str:
    ua = user_agent.strip()
    if not ua:
        return "unknown"
    if _SCANNER_UA_RE.search(ua):
        return "scanner"
    if _HTTP_CLIENT_UA_RE.search(ua):
        return "http_client"
    if _BROWSER_UA_RE.search(ua):
        return "browser"
    return "custom_agent"


def profile_session(
    requests: list[dict[str, Any]],
    events: list[dict[str, Any]],
    *,
    canaries: list[dict[str, Any]] | None = None,
    chain_progress: list[dict[str, Any]] | None = None,
    thinking_pause_min_s: float = 3.0,
    dormant_gap_s: float = 120.0,
) -> dict[str, Any]:
    """Compute a multi-dimensional behavioral profile from session requests and events.

    Dimensions (§8.3):
      - ``rhythm``: inter-request intervals, burstiness, and reasoning pauses.
      - ``strategy``: breadth vs depth, chain switches, backtracking, intent n-grams.
      - ``fingerprint``: User-Agent class, header order consistency, payload style.
      - ``suspicion``: honeypot/prompt probes, duplicate probing, random 404 probing.
      - ``deception``: canary reuses, ceiling hits/persistence, abandon drops, overall level.
    """
    # ---- 1. Rhythm ---------------------------------------------------------
    timestamps = [ts for r in requests if (ts := _parse_ts(r.get("ts"))) is not None]
    timestamps.sort()
    intervals = [
        round(max(0.0, timestamps[i] - timestamps[i - 1]), 4)
        for i in range(1, len(timestamps))
    ]
    active_intervals = [dt for dt in intervals if dt <= dormant_gap_s]
    burst_intervals = [dt for dt in active_intervals if dt < 0.2]
    thinking_pauses = [dt for dt in active_intervals if dt >= thinking_pause_min_s]
    sorted_active = sorted(active_intervals)

    rhythm = {
        "request_count": len(requests),
        "interval_count": len(active_intervals),
        "min_interval_s": round(sorted_active[0], 3) if sorted_active else 0.0,
        "median_interval_s": round(statistics.median(sorted_active), 3) if sorted_active else 0.0,
        "mean_interval_s": round(statistics.fmean(sorted_active), 3) if sorted_active else 0.0,
        "p95_interval_s": round(_percentile(sorted_active, 95.0), 3),
        "max_interval_s": round(sorted_active[-1], 3) if sorted_active else 0.0,
        "burst_ratio": (
            round(len(burst_intervals) / len(active_intervals), 3) if active_intervals else 0.0
        ),
        "thinking_pause_count": len(thinking_pauses),
        "thinking_pause_mean_s": (
            round(statistics.fmean(thinking_pauses), 3) if thinking_pauses else 0.0
        ),
        "dormant_gaps": len(intervals) - len(active_intervals),
    }

    # ---- 2. Strategy -------------------------------------------------------
    unique_paths: set[str] = set()
    chain_sequence: list[tuple[str, int]] = []
    primary_intents: list[str] = []
    all_intent_counts: Counter[str] = Counter()
    max_depth_by_chain: dict[str, int] = {}

    if chain_progress:
        for p in chain_progress:
            cid = str(p.get("chain_id", ""))
            stg = str(p.get("stage", ""))
            if cid:
                max_depth_by_chain[cid] = max(max_depth_by_chain.get(cid, 0), _stage_depth(stg))

    for req in requests:
        path = str(req.get("path", ""))
        if path:
            unique_paths.add(path)
        intents = _parse_json(req.get("intents_json", req.get("intents")), [])
        if isinstance(intents, list) and intents:
            first = str(intents[0])
            primary_intents.append(first)
            for item in intents:
                all_intent_counts[str(item)] += 1
        cs = _split_chain_stage(req.get("chain_stage"))
        if cs is not None:
            cid, _stage, depth = cs
            chain_sequence.append((cid, depth))
            max_depth_by_chain[cid] = max(max_depth_by_chain.get(cid, 0), depth)

    chain_switches = 0
    backtrack_count = 0
    visited_chains: set[str] = set()
    peak_depth_seen: dict[str, int] = {}
    prev_chain: str | None = None
    prev_depth: int = 0
    for cid, depth in chain_sequence:
        if prev_chain is not None and cid != prev_chain:
            chain_switches += 1
            if cid in visited_chains:
                backtrack_count += 1
        elif (prev_chain == cid and depth < prev_depth) or (
            cid in peak_depth_seen and depth < peak_depth_seen[cid]
        ):
            backtrack_count += 1
        visited_chains.add(cid)
        peak_depth_seen[cid] = max(peak_depth_seen.get(cid, 0), depth)
        prev_chain = cid
        prev_depth = depth

    bigrams: Counter[str] = Counter(
        f"{primary_intents[i]} -> {primary_intents[i + 1]}"
        for i in range(len(primary_intents) - 1)
    )
    trigrams: Counter[str] = Counter(
        f"{primary_intents[i]} -> {primary_intents[i + 1]} -> {primary_intents[i + 2]}"
        for i in range(len(primary_intents) - 2)
    )

    breadth = len(unique_paths)
    max_depth = max(max_depth_by_chain.values(), default=0)
    strategy = {
        "breadth_unique_paths": breadth,
        "max_depth": max_depth,
        "depth_by_chain": dict(sorted(max_depth_by_chain.items())),
        "breadth_depth_ratio": round(breadth / max(1, max_depth), 2),
        "chain_switches": chain_switches,
        "backtrack_count": backtrack_count,
        "top_intents": [
            {"intent": k, "count": v} for k, v in all_intent_counts.most_common(6)
        ],
        "intent_bigrams": [
            {"ngram": k, "count": v} for k, v in bigrams.most_common(5)
        ],
        "intent_trigrams": [
            {"ngram": k, "count": v} for k, v in trigrams.most_common(5)
        ],
    }

    # ---- 3. Tool fingerprint -----------------------------------------------
    uas: Counter[str] = Counter()
    header_orders: Counter[str] = Counter()
    distinct_payloads: set[str] = set()
    for req in requests:
        hdrs = _parse_json(req.get("headers_json", req.get("headers")), {})
        if isinstance(hdrs, dict):
            ua = str(hdrs.get("user-agent", ""))
            if ua:
                uas[ua] += 1
            if hdrs:
                order_sig = ",".join(str(k).lower() for k in hdrs)
                header_orders[order_sig] += 1
        q = str(req.get("query") or "")
        body = str(req.get("body_sample") or "")
        if q:
            distinct_payloads.add(f"q:{q}")
        if body:
            distinct_payloads.add(f"b:{body}")

    dominant_ua = uas.most_common(1)[0][0] if uas else ""
    ua_class = _classify_ua(dominant_ua)
    header_stability = (
        round(header_orders.most_common(1)[0][1] / len(requests), 3)
        if requests and header_orders
        else 0.0
    )

    if ua_class == "scanner" or (rhythm["burst_ratio"] >= 0.7 and len(requests) >= 15):
        payload_style = "automated_scanner"
    elif len(distinct_payloads) >= 8 and (
        thinking_pauses or chain_switches >= 2 or len(max_depth_by_chain) >= 2
    ):
        payload_style = "adaptive_agent"
    elif distinct_payloads:
        payload_style = "scripted_probe"
    else:
        payload_style = "minimal"

    fingerprint = {
        "dominant_user_agent": dominant_ua,
        "ua_class": ua_class,
        "distinct_user_agents": len(uas),
        "header_order_stability": header_stability,
        "distinct_payloads": len(distinct_payloads),
        "payload_style": payload_style,
    }

    # ---- 4. Suspicion signals ----------------------------------------------
    req_sig_counts: Counter[tuple[str, str, str, str]] = Counter()
    not_found_paths: set[str] = set()
    suspicion_intent_hits = 0
    for req in requests:
        sig = (
            str(req.get("method", "")),
            str(req.get("path", "")),
            str(req.get("query") or ""),
            str(req.get("body_sample") or ""),
        )
        req_sig_counts[sig] += 1
        if req.get("status") == 404:
            not_found_paths.add(str(req.get("path", "")))
        intents = _parse_json(req.get("intents_json", req.get("intents")), [])
        if isinstance(intents, list) and any(str(i) in _SENSITIVE_INTENTS for i in intents):
            suspicion_intent_hits += 1

    duplicate_requests = sum(c - 1 for c in req_sig_counts.values() if c > 1)

    suspicion_events = 0
    abandon_events = 0
    ceiling_entries: set[str] = set()
    canary_reuse_events = 0
    for ev in events:
        etype = str(ev.get("type", ""))
        payload = _parse_json(ev.get("payload_json", ev.get("payload")), {})
        if etype == "agent.suspicion_signal":
            suspicion_events += 1
        elif etype == "agent.abandon_suspected":
            abandon_events += 1
        elif etype == "canary.reused":
            canary_reuse_events += 1
        elif (
            etype == "chain.stage_entered"
            and isinstance(payload, dict)
            and payload.get("ceiling") is True
        ):
            ceiling_entries.add(f"{payload.get('chain')}:{payload.get('stage')}")

    suspicion = {
        "suspicion_events": suspicion_events,
        "suspicion_intent_hits": suspicion_intent_hits,
        "duplicate_requests": duplicate_requests,
        "unique_404_probes": len(not_found_paths),
    }

    # ---- 5. Deception depth ------------------------------------------------
    ceiling_requests = sum(
        1
        for r in requests
        if str(r.get("chain_stage") or "") in CEILING_STAGES
    )
    canary_reuses = canary_reuse_events
    reused_kinds: set[str] = set()
    if canaries:
        total_from_rows = sum(int(c.get("reuse_count", 0)) for c in canaries)
        canary_reuses = max(canary_reuses, total_from_rows)
        reused_kinds = {
            str(c.get("kind", ""))
            for c in canaries
            if int(c.get("reuse_count", 0)) > 0 and c.get("kind")
        }

    deception_points = (
        len(max_depth_by_chain) * 2
        + len(ceiling_entries) * 3
        + min(ceiling_requests, 6)
        + min(canary_reuses, 5) * 2
    )
    if deception_points >= 12:
        deception_level = "high"
    elif deception_points >= 5:
        deception_level = "moderate"
    else:
        deception_level = "low"

    deception = {
        "canary_reuse_count": canary_reuses,
        "reused_canary_kinds": sorted(reused_kinds),
        "ceilings_reached": sorted(ceiling_entries),
        "ceiling_requests": ceiling_requests,
        "abandon_suspected_count": abandon_events,
        "deception_level": deception_level,
    }

    return {
        "rhythm": rhythm,
        "strategy": strategy,
        "fingerprint": fingerprint,
        "suspicion": suspicion,
        "deception": deception,
    }
