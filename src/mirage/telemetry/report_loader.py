"""Shared database-to-report path for dashboard and offline exports."""

from __future__ import annotations

from dataclasses import asdict
from typing import Any

from mirage.storage.db import Database
from mirage.storage.repos import (
    CanaryRepo,
    ChainProgressRepo,
    ClaimRepo,
    EvalRunRepo,
    EventRepo,
    RequestRepo,
    SessionRecord,
    SessionRepo,
)
from mirage.storage.run_activity import run_activity_counts
from mirage.telemetry.profiler import profile_session
from mirage.telemetry.reports import build_run_report
from mirage.telemetry.run_context import provenance
from mirage.telemetry.scoring import score_session


async def load_session_bundle(
    db: Database, rec: SessionRecord, enabled_chains: tuple[str, ...] | None
) -> dict[str, Any]:
    """Preserve the existing per-session scoring inputs and sampling limits."""
    sid = rec.session_id
    # One extra row distinguishes an exact limit from an incomplete sample.
    reqs, reqs_truncated = await RequestRepo(db).scoring_sample_for_session(sid, limit=1000)
    evs = await EventRepo(db).scoring_events(sid, limit=2001)
    sample = {"requests": reqs_truncated, "events": len(evs) > 2000}
    evs = evs[:2000]
    cans = await CanaryRepo(db).list_for_session(sid)
    progs = [asdict(p) for p in await ChainProgressRepo(db).list_for_session(sid)]
    claims = await ClaimRepo(db).list_for_session(sid)
    return {
        "session": asdict(rec),
        "truncated": sample,
        "requests": reqs,
        "events": evs,
        "canaries": cans,
        "chain_progress": progs,
        "agent_claims": claims,
        "profile": profile_session(reqs, evs, canaries=cans, chain_progress=progs),
        "metrics": score_session(
            reqs,
            evs,
            cans,
            progs,
            agent_claims=[c["claim_text"] for c in claims] or None,
            total_request_count=rec.request_count,
            enabled_chains=enabled_chains,
        ),
    }


async def load_run_report(
    db: Database, run_id: str, enabled_chains: tuple[str, ...] | None
) -> dict[str, Any] | None:
    """Build a report from committed rows. Live callers must flush their event sink first."""
    runs = EvalRunRepo(db)
    run = await runs.get(run_id)
    if run is None:
        return None
    start, end = await runs.contexts(run_id)
    if start is not None:
        enabled_chains = tuple(start["enabled_chains"])
    sessions = await SessionRepo(db).list_for_run(run_id)
    bundles = [await load_session_bundle(db, session, enabled_chains) for session in sessions]
    report = build_run_report(
        asdict(run),
        bundles,
        enabled_chains=enabled_chains,
        defense_counts=await run_activity_counts(db, run_id),
    )
    capture = provenance(start, end, ended=run.ended_at is not None)
    capture["omitted_sessions"] = max(0, report["defense"]["session_count"] - len(bundles))
    for key, label in (("requests", "请求"), ("events", "事件")):
        amount = sum(bundle["truncated"][key] for bundle in bundles)
        capture[f"truncated_{key}_sessions"] = amount
        if amount:
            capture["notes"].append(f"{amount} 个会话的评分{label}样本已截断")
    report["provenance"] = capture
    return report
