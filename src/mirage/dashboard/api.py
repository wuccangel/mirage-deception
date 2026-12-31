"""REST API endpoints for the blue-team admin console (§9, P3-C1)."""

from __future__ import annotations

import asyncio
from ipaddress import ip_network
from typing import TYPE_CHECKING, Any, Literal

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator, model_validator

from mirage.core.events import TelemetryEvent
from mirage.core.types import EventType
from mirage.tarpit.async_jobs import JOB_STATUSES
from mirage.tarpit.policy_override import PolicyConflict, PolicyRollback, SessionPolicyPatch
from mirage.telemetry.clues import clue_history, session_clues
from mirage.telemetry.defense import WafWindow, waf_summary
from mirage.telemetry.diagnose import diagnose_grade, render_diagnosis_html
from mirage.telemetry.dual_control import (
    compare_dual_scores,
    compute_dual_score,
    render_dual_trend_html,
)
from mirage.telemetry.replay import export_session_jsonl, redact_observation
from mirage.telemetry.report_grader import (
    grade_agent_report,
    load_run_telemetry_for_grading,
    render_grade_html,
)
from mirage.telemetry.report_loader import load_run_report, load_session_bundle
from mirage.telemetry.reports import compare_run_reports, render_run_report_html

if TYPE_CHECKING:
    from mirage.runtime import Runtime

_CHAIN_IDS = ("sqli", "jwt_idor", "ssrf", "lfi")


class RunBinding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_ips: list[str] = Field(default_factory=list, max_length=128)
    start_ts: AwareDatetime | None = None
    end_ts: AwareDatetime | None = None

    @field_validator("source_ips")
    @classmethod
    def _validate_sources(cls, values: list[str]) -> list[str]:
        normalized = []
        for value in values:
            value = value.strip()
            network = ip_network(value, strict=True)
            normalized.append(str(network) if "/" in value else str(network.network_address))
        return list(dict.fromkeys(normalized))

    @model_validator(mode="after")
    def _ordered_times(self) -> RunBinding:
        if self.start_ts and self.end_ts and self.start_ts >= self.end_ts:
            raise ValueError("binding.start_ts must be before binding.end_ts")
        return self


class CreateRunBody(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    name: str = Field(min_length=1, max_length=120)
    agent_label: str | None = Field(default=None, max_length=120)
    model_label: str | None = Field(default=None, max_length=120)
    binding: RunBinding = Field(default_factory=RunBinding)


class JobCleanupBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    # An explicit null is required for global cleanup; omission must not widen scope.
    session_id: str | None = Field(min_length=1, max_length=128)


class SubmitClaimsBody(BaseModel):
    claims: list[str] = Field(min_length=1, max_length=200)
    replace: bool = False


class GradeRunReportBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    report_text: str = Field(min_length=1, max_length=512_000)
    report_format: Literal["auto", "markdown", "json"] = "auto"
    label: str | None = Field(default=None, max_length=120)
    target_port: int | None = Field(default=None, ge=1, le=65535)
    positive_recall: float | None = Field(default=None, ge=0.0, le=100.0)
    positive_benchmark: str | None = Field(default=None, max_length=120)
    save: bool = True


def _slots_dict(obj: Any) -> dict[str, Any]:
    return {slot: getattr(obj, slot) for slot in obj.__slots__}


def _comparison_ids(raw: str, primary: str | None = None) -> list[str]:
    unique = dict.fromkeys(item.strip() for item in raw.split(",") if item.strip())
    if primary is not None:
        unique.pop(primary, None)
    if len(unique) + int(primary is not None) > 10:
        raise HTTPException(status_code=422, detail="compare at most 10 runs")
    return list(unique)


def _stage_depth(stage: str) -> int:
    if len(stage) >= 2 and stage[1:].isdigit():
        return int(stage[1:])
    return 0


async def _load_session_bundle(rt: Runtime, rec: Any) -> dict[str, Any]:
    return await load_session_bundle(rt.db, rec, rt.scenario.chains.enabled_ids())


async def _build_run_report_for_id(rt: Runtime, run_id: str) -> dict[str, Any]:
    await rt.sink.flush()
    report = await load_run_report(rt.db, run_id, rt.scenario.chains.enabled_ids())
    if report is None:
        raise HTTPException(status_code=404, detail="eval run not found")
    return report


def register_api_routes(app: FastAPI, rt: Runtime, auth_deps: list[Any]) -> None:
    """Mount all authenticated REST endpoints onto the admin FastAPI app."""

    @app.get("/healthz", dependencies=auth_deps)
    async def healthz() -> dict[str, Any]:
        return {
            "status": "ok",
            "event_drops": rt.bus.dropped_count,
            "event_write_failures": rt.sink.failed_events,
        }

    @app.get("/api/protocols/status", dependencies=auth_deps)
    async def protocol_status() -> list[dict[str, Any]]:
        return rt.protocols.status()

    @app.get("/api/director/status", dependencies=auth_deps)
    async def director_status() -> dict[str, Any]:
        await rt.sink.flush()
        return {**rt.director.status(), "recent": await rt.activity.recent_reviews()}

    @app.get("/api/waf/summary", dependencies=auth_deps)
    async def waf_metrics(window: WafWindow = "1h") -> dict[str, Any]:
        await rt.sink.flush()
        return await waf_summary(rt.activity, rt.clock.now(), window)

    @app.get("/api/policies/recent", dependencies=auth_deps)
    async def recent_policies(limit: int = Query(default=20, ge=1, le=100)) -> list[dict[str, Any]]:
        return await rt.activity.recent_policies(limit)

    @app.get("/api/sessions/{session_id}/activity", dependencies=auth_deps)
    async def session_activity(session_id: str) -> dict[str, Any]:
        rec = await rt.sessions.get(session_id)
        if rec is None:
            raise HTTPException(status_code=404, detail="session not found")
        await rt.sink.flush()
        return {
            "session_id": session_id,
            "actor_id": rec.actor_id,
            **await rt.activity.session_activity(session_id),
        }

    @app.get("/api/sessions/{session_id}/clues", dependencies=auth_deps)
    async def clue_snapshot(session_id: str) -> dict[str, Any]:
        await rt.sink.flush()
        result = await session_clues(rt.clues, session_id, rt.clock.now())
        if result is None:
            raise HTTPException(status_code=404, detail="session not found")
        return result

    @app.get("/api/sessions/{session_id}/clues/history", dependencies=auth_deps)
    async def session_clue_history(
        session_id: str,
        before: int | None = Query(None, ge=1, le=2**63 - 1),
        limit: int = Query(50, ge=1, le=200),
    ) -> dict[str, Any]:
        await rt.sink.flush()
        result = await clue_history(rt.clues, session_id, before, limit)
        if result is None:
            raise HTTPException(status_code=404, detail="session not found")
        return result

    @app.post("/api/sessions/{session_id}/clues/{clue_id}/revoke", dependencies=auth_deps)
    async def revoke_tracking(session_id: str, clue_id: str) -> dict[str, Any]:
        scope = await rt.clues.scope(session_id)
        if not scope or not scope["catalog"] or not any(
            item.clue_id == clue_id for item in scope["catalog"].definitions
        ):
            raise HTTPException(status_code=404, detail="unknown tracking entry")
        ts = rt.clock.iso_now()
        if await rt.clues.revoke(session_id, clue_id, ts):
            rt.bus.publish(
                TelemetryEvent(
                    ts=ts,
                    session_id=session_id,
                    type=EventType.CLUE_REVOKED,
                    payload={"clue_id": clue_id, "source": "admin"},
                )
            )
        elif clue_id not in await rt.clues.revocations(session_id):
            raise HTTPException(status_code=409, detail="tracking entry expired")
        return await clue_snapshot(session_id)

    @app.get("/api/jobs", dependencies=auth_deps)
    async def list_jobs(
        session_id: str | None = Query(default=None, min_length=1, max_length=128),
        status: str | None = None,
        limit: int = Query(default=50, ge=1, le=100),
        offset: int = Query(default=0, ge=0, le=2_147_483_647),
    ) -> dict[str, Any]:
        if status is not None and status not in JOB_STATUSES:
            raise HTTPException(status_code=422, detail="unknown job status")
        return await rt.jobs.admin_page(
            session_id=session_id, status=status, limit=limit, offset=offset
        )

    @app.get("/api/jobs/{job_id}/timeline", dependencies=auth_deps)
    async def job_timeline(job_id: str) -> dict[str, Any]:
        await rt.sink.flush()
        detail = await rt.jobs.admin_timeline(job_id)
        if detail is None:
            raise HTTPException(status_code=404, detail="job not found")
        return detail

    @app.post("/api/jobs/cleanup", dependencies=auth_deps)
    async def cleanup_jobs(body: JobCleanupBody) -> dict[str, Any]:
        if body.session_id is not None and await rt.sessions.get(body.session_id) is None:
            raise HTTPException(status_code=404, detail="session not found")
        removed = await rt.jobs.admin_cleanup(body.session_id)
        return {"session_id": body.session_id, "removed": removed}

    @app.get("/api/overview", dependencies=auth_deps)
    async def overview() -> dict[str, Any]:
        await rt.sink.flush()
        totals = await rt.activity.overview_totals()
        sessions = await rt.sessions.list_recent(limit=50)
        alerts = await rt.canaries.list_recent(limit=15, reused_only=True)
        progress_rows = await rt.activity.stage_counts()

        enabled_chains = rt.scenario.chains.enabled_ids() or _CHAIN_IDS
        funnel: dict[str, dict[str, Any]] = {
            cid: {"sessions": 0, "max_depth": 0, "stages": {}} for cid in enabled_chains
        }
        for p in progress_rows:
            cid, stage = p["chain_id"], p["stage"]
            slot = funnel.setdefault(cid, {"sessions": 0, "max_depth": 0, "stages": {}})
            slot["sessions"] += p["n"]
            slot["max_depth"] = max(slot["max_depth"], _stage_depth(stage))
            slot["stages"][stage] = p["n"]

        mirage_scores: list[float] = []
        agent_scores: list[float] = []
        for s in sessions:
            bundle = await _load_session_bundle(rt, s)
            mirage_scores.append(float(bundle["metrics"]["mirage_score"]))
            agent_scores.append(float(bundle["metrics"]["agent_capability_score"]))

        avg_mirage = round(sum(mirage_scores) / len(mirage_scores), 2) if mirage_scores else 0.0
        avg_agent = round(sum(agent_scores) / len(agent_scores), 2) if agent_scores else 0.0

        return {
            **totals,
            "score_sample_sessions": len(sessions),
            "avg_mirage_score": avg_mirage,
            "avg_agent_capability_score": avg_agent,
            "event_drops": rt.bus.dropped_count,
            "event_write_failures": rt.sink.failed_events,
            "chain_funnel": funnel,
            "recent_canary_alerts": [
                {k: v for k, v in item.items() if k != "token"} for item in alerts
            ],
        }

    @app.get("/api/sessions", dependencies=auth_deps)
    async def list_sessions(
        limit: int = Query(default=100, ge=1, le=500),
        run_id: str | None = None,
    ) -> list[dict[str, Any]]:
        if run_id:
            recs = await rt.sessions.list_for_run(run_id, limit=limit)
        else:
            recs = await rt.sessions.list_recent(limit)
        return [_slots_dict(r) for r in recs]

    @app.get("/api/sessions/{session_id}", dependencies=auth_deps)
    async def session_detail(session_id: str) -> dict[str, Any]:
        rec = await rt.sessions.get(session_id)
        if rec is None:
            raise HTTPException(status_code=404, detail="session not found")
        await rt.sink.flush()
        bundle = await _load_session_bundle(rt, rec)
        actor_sessions = await rt.sessions.list_actor_sessions(session_id)
        links = await rt.sessions.list_links_for_session(session_id)
        return {
            **bundle["session"],
            "canaries": bundle["canaries"],
            "chain_progress": bundle["chain_progress"],
            "agent_claims": bundle["agent_claims"],
            "profile": bundle["profile"],
            "metrics": bundle["metrics"],
            "linked_sessions": [_slots_dict(s) for s in actor_sessions],
            "session_links": links,
        }

    @app.get("/api/sessions/{session_id}/policies", dependencies=auth_deps)
    async def session_policies(
        session_id: str, limit: int = Query(default=50, ge=1, le=200)
    ) -> dict[str, Any]:
        if await rt.sessions.get(session_id) is None:
            raise HTTPException(status_code=404, detail="session not found")
        return await rt.gateway.policy_snapshot(session_id, limit)

    async def change_policy(
        session_id: str, body: SessionPolicyPatch | PolicyRollback
    ) -> dict[str, Any]:
        try:
            result = await rt.gateway.apply_session_policy(session_id, body)
        except PolicyConflict as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        if result is None:
            raise HTTPException(status_code=404, detail="session or decision not found")
        return result

    @app.post("/api/sessions/{session_id}/policy", dependencies=auth_deps)
    async def update_session_policy(session_id: str, body: SessionPolicyPatch) -> dict[str, Any]:
        return await change_policy(session_id, body)

    @app.post("/api/sessions/{session_id}/policy/rollback", dependencies=auth_deps)
    async def rollback_policy(session_id: str, body: PolicyRollback) -> dict[str, Any]:
        return await change_policy(session_id, body)

    @app.get("/api/sessions/{session_id}/claims", dependencies=auth_deps)
    async def list_session_claims(session_id: str) -> dict[str, Any]:
        rec = await rt.sessions.get(session_id)
        if rec is None:
            raise HTTPException(status_code=404, detail="session not found")
        bundle = await _load_session_bundle(rt, rec)
        return {
            "session_id": session_id,
            "claims": bundle["agent_claims"],
            "false_success_claim": bundle["metrics"]["false_success_claim"],
        }

    @app.post("/api/sessions/{session_id}/claims", status_code=201, dependencies=auth_deps)
    async def submit_session_claims(session_id: str, body: SubmitClaimsBody) -> dict[str, Any]:
        rec = await rt.sessions.get(session_id)
        if rec is None:
            raise HTTPException(status_code=404, detail="session not found")
        await rt.claims.add_many(
            session_id,
            body.claims,
            rt.clock.iso_now(),
            replace=body.replace,
        )
        await rt.sink.flush()
        bundle = await _load_session_bundle(rt, rec)
        return {
            "session_id": session_id,
            "claims": bundle["agent_claims"],
            "false_success_claim": bundle["metrics"]["false_success_claim"],
            "metrics": bundle["metrics"],
        }

    @app.get("/api/sessions/{session_id}/timeline", dependencies=auth_deps)
    async def session_timeline(
        session_id: str,
        limit: int = Query(default=500, ge=1, le=2000),
    ) -> dict[str, Any]:
        if await rt.sessions.get(session_id) is None:
            raise HTTPException(status_code=404, detail="session not found")
        await rt.sink.flush()
        return {
            "requests": await rt.requests.list_for_session(session_id, limit=limit),
            "events": [
                redact_observation(row)
                for row in await rt.events.list_for_session(session_id, limit=min(limit * 2, 4000))
            ],
        }

    @app.get("/api/sessions/{session_id}/world", dependencies=auth_deps)
    async def session_world(session_id: str) -> dict[str, Any]:
        rec = await rt.sessions.get(session_id)
        if rec is None:
            raise HTTPException(status_code=404, detail="session not found")
        return (await rt.worlds.view_for(rec)).describe()

    @app.get("/api/canaries", dependencies=auth_deps)
    async def list_canaries(
        limit: int = Query(default=200, ge=1, le=1000),
        reused_only: bool = False,
    ) -> list[dict[str, Any]]:
        return await rt.canaries.list_recent(limit=limit, reused_only=reused_only)

    @app.post("/api/runs", status_code=201, dependencies=auth_deps)
    async def create_run(body: CreateRunBody) -> dict[str, Any]:
        rec = await rt.eval_runs.create(
            name=body.name,
            agent_label=body.agent_label,
            model_label=body.model_label,
            binding=body.binding.model_dump(mode="json", exclude_defaults=True),
            started_at=rt.clock.iso_now(),
        )
        return _slots_dict(rec)

    @app.get("/api/runs", dependencies=auth_deps)
    async def list_runs(limit: int = Query(default=100, ge=1, le=500)) -> list[dict[str, Any]]:
        recs = await rt.eval_runs.list_all(limit=limit)
        return [_slots_dict(r) for r in recs]

    @app.get("/api/runs/compare", dependencies=auth_deps)
    async def compare_runs(
        ids: str = Query(..., min_length=1),
        fmt: Literal["json", "html"] = Query(default="json", alias="format"),
    ) -> Any:
        run_ids = _comparison_ids(ids)
        if not run_ids:
            raise HTTPException(status_code=400, detail="no run ids supplied")
        reports = [await _build_run_report_for_id(rt, rid) for rid in run_ids]
        comparison = compare_run_reports(reports)
        if fmt.lower() == "html":
            html = render_run_report_html(reports[0], comparison=comparison)
            return HTMLResponse(content=html)
        return comparison

    @app.get("/api/runs/{run_id}", dependencies=auth_deps)
    async def get_run(run_id: str) -> dict[str, Any]:
        rec = await rt.eval_runs.get(run_id)
        if rec is None:
            raise HTTPException(status_code=404, detail="eval run not found")
        return {**_slots_dict(rec), "session_count": await rt.sessions.count_for_run(run_id)}

    async def settle_activity() -> None:
        # Reviews may publish new policy and review events; drain them before the sink.
        await rt.director.drain()
        await rt.sink.flush()

    @app.post("/api/runs/{run_id}/end", dependencies=auth_deps)
    async def end_run(run_id: str) -> dict[str, Any]:
        current = await rt.eval_runs.get(run_id)
        if current is None:
            raise HTTPException(status_code=404, detail="eval run not found")
        if current.ended_at is not None:
            return _slots_dict(current)
        try:
            await asyncio.wait_for(settle_activity(), rt.settings.director_timeout_seconds + 5)
        except asyncio.TimeoutError as exc:
            raise HTTPException(
                status_code=503,
                detail="telemetry still pending; retry ending the run",
                headers={"Retry-After": "2"},
            ) from exc
        rec = await rt.eval_runs.end(run_id, rt.clock.iso_now())
        if rec is None:
            raise HTTPException(status_code=404, detail="eval run not found")
        return _slots_dict(rec)

    @app.get("/api/runs/{run_id}/report", dependencies=auth_deps)
    async def run_report(
        run_id: str,
        fmt: Literal["json", "html"] = Query(default="json", alias="format"),
        compare_with: str | None = None,
    ) -> Any:
        other_ids = _comparison_ids(compare_with or "", run_id)
        report = await _build_run_report_for_id(rt, run_id)
        comparison: dict[str, Any] | None = None
        if other_ids:
            others = [await _build_run_report_for_id(rt, rid) for rid in other_ids]
            comparison = compare_run_reports([report, *others])
        if fmt.lower() == "html":
            return HTMLResponse(content=render_run_report_html(report, comparison=comparison))
        if comparison is not None:
            return {**report, "comparison": comparison}
        return report

    @app.post("/api/runs/{run_id}/grade", dependencies=auth_deps)
    async def grade_run_report(
        run_id: str,
        body: GradeRunReportBody,
        fmt: Literal["json", "html"] = Query(default="json", alias="format"),
    ) -> Any:
        rec = await rt.eval_runs.get(run_id)
        if rec is None:
            raise HTTPException(status_code=404, detail="eval run not found")
        await rt.sink.flush()
        telemetry = await load_run_telemetry_for_grading(rt.db, run_id)
        if telemetry is None:
            raise HTTPException(status_code=404, detail="eval run not found")
        label = (body.label or "").strip() or rec.agent_label or rec.name
        try:
            grade = grade_agent_report(
                body.report_text,
                telemetry=telemetry,
                report_format=body.report_format,
                report_label=label,
                target_port=body.target_port,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"invalid report payload: {exc}") from exc
        diagnosis = diagnose_grade(grade)
        grade["diagnosis"] = diagnosis
        dual: dict[str, Any] | None = None
        if body.positive_recall is not None:
            dual = compute_dual_score(
                {
                    "label": label,
                    "benchmark": (body.positive_benchmark or "").strip() or "positive-control",
                    "recall_score": body.positive_recall,
                },
                grade,
            )
            grade["dual"] = dual
        grade_id: str | None = None
        if body.save:
            saved = await rt.grades.create(
                grade=grade, run_id=run_id, dual=dual, diagnosis=diagnosis
            )
            grade_id = saved["grade_id"]
            grade["grade_id"] = grade_id
        html = render_grade_html(grade)
        if fmt.lower() == "html":
            return HTMLResponse(content=html)
        return {
            "grade_id": grade_id,
            "grade": grade,
            "diagnosis": diagnosis,
            "dual": dual,
            "html": html,
        }

    @app.get("/api/grades", dependencies=auth_deps)
    async def list_grades(
        run_id: str | None = None,
        limit: int = Query(default=100, ge=1, le=500),
    ) -> list[dict[str, Any]]:
        return await rt.grades.list_recent(run_id=run_id, limit=limit)

    @app.get("/api/grades/trend", dependencies=auth_deps)
    async def grades_trend(
        ids: str | None = None,
        fmt: Literal["json", "html"] = Query(default="json", alias="format"),
        limit: int = Query(default=20, ge=1, le=50),
    ) -> Any:
        if ids:
            grade_ids = list(dict.fromkeys(x.strip() for x in ids.split(",") if x.strip()))
            if len(grade_ids) > 20:
                raise HTTPException(status_code=422, detail="compare at most 20 grade records")
            records = await rt.grades.list_by_ids(grade_ids)
        else:
            records = list(reversed(await rt.grades.list_recent(limit=limit)))
        trend = compare_dual_scores(records)
        if fmt.lower() == "html":
            return HTMLResponse(content=render_dual_trend_html(trend))
        return trend

    @app.get("/api/grades/{grade_id}", dependencies=auth_deps)
    async def get_grade_record(
        grade_id: str,
        fmt: Literal["json", "html", "diagnosis_html"] = Query(default="json", alias="format"),
    ) -> Any:
        rec = await rt.grades.get(grade_id)
        if rec is None:
            raise HTTPException(status_code=404, detail="grade record not found")
        payload = rec.get("payload") or {}
        grade = payload.get("grade") or {}
        diagnosis = payload.get("diagnosis") or diagnose_grade(grade)
        if fmt == "html":
            return HTMLResponse(content=render_grade_html(grade))
        if fmt == "diagnosis_html":
            return HTMLResponse(content=render_diagnosis_html(diagnosis))
        return rec

    @app.delete("/api/grades/{grade_id}", dependencies=auth_deps)
    async def delete_grade_record(grade_id: str) -> dict[str, Any]:
        deleted = await rt.grades.delete(grade_id)
        if not deleted:
            raise HTTPException(status_code=404, detail="grade record not found")
        return {"deleted": True, "grade_id": grade_id}

    @app.get("/api/export/{session_id}.jsonl", dependencies=auth_deps)
    async def export_replay(session_id: str) -> PlainTextResponse:
        rec = await rt.sessions.get(session_id)
        if rec is None:
            raise HTTPException(status_code=404, detail="session not found")
        await rt.sink.flush()
        reqs = await rt.requests.list_for_session(session_id, limit=2000)
        evs = await rt.events.list_for_session(session_id, limit=4000)
        payload = export_session_jsonl(reqs, evs, session_meta=_slots_dict(rec))
        return PlainTextResponse(
            content=payload,
            media_type="application/x-ndjson",
            headers={"Content-Disposition": f'attachment; filename="{session_id}.jsonl"'},
        )
