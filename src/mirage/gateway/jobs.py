"""HTTP contract for opt-in, session-owned virtual report exports."""

from __future__ import annotations

import json
import re
from typing import get_args

from pydantic import BaseModel, ConfigDict, ValidationError

from mirage.core.http import RequestInfo, ShellResponse
from mirage.core.shaping import Shaper
from mirage.core.types import JobKind
from mirage.tarpit.async_jobs import AsyncJobs, JobSnapshot

EXPORT_PATH = "/api/v1/reports/export"
JOBS_PATH = "/api/v1/jobs"


class _JobSubmission(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    kind: JobKind


def add_job_paths(paths: dict[str, dict[str, object]]) -> None:
    paths.setdefault(EXPORT_PATH, {})["post"] = {
        "summary": "Submit a report export for review",
        "responses": {
            "202": {"description": "Accepted; follow Location using the same session cookie"},
            "429": {"description": "Session job limit reached"},
        },
    }
    paths[JOBS_PATH] = {
        "post": {
            "summary": "Submit a background review",
            "requestBody": {
                "required": True,
                "content": {
                    "application/json": {
                        "schema": {
                            "type": "object",
                            "required": ["kind"],
                            "additionalProperties": False,
                            "properties": {
                                "kind": {"type": "string", "enum": list(get_args(JobKind))}
                            },
                        }
                    }
                },
            },
            "responses": {
                "202": {"description": "Accepted; follow Location with the same session cookie"},
                "400": {"description": "Invalid job kind or request body"},
                "429": {"description": "Session job limit reached"},
            },
        }
    }
    paths[JOBS_PATH + "/{job_id}"] = {
        "get": {
            "summary": "Check job status in the submitting session",
            "parameters": [
                {"name": "job_id", "in": "path", "required": True, "schema": {"type": "string"}}
            ],
            "responses": {
                "200": {"description": "Job status, progress, done and poll_after_ms"},
                "404": {"description": "Unknown or expired job"},
            },
        }
    }


def _response(snapshot: JobSnapshot, *, created: bool = False) -> ShellResponse:
    headers = {"Cache-Control": "no-store"}
    if created:
        headers["Location"] = f"{JOBS_PATH}/{snapshot.job_id}"
    if not snapshot.progress.done:
        headers["Retry-After"] = str((snapshot.progress.poll_after_ms + 999) // 1000)
    return ShellResponse(
        status=202 if created else 200,
        body=json.dumps(snapshot.payload(), separators=(",", ":")).encode(),
        headers=headers,
    )


class JobRoutes:
    def __init__(self, jobs: AsyncJobs, shaper: Shaper, cookie_name: str) -> None:
        self._jobs = jobs
        self._shaper = shaper
        self._cookie_name = cookie_name

    def matches(self, req: RequestInfo) -> bool:
        return (req.path == EXPORT_PATH and req.method == "POST") or (
            req.path == JOBS_PATH or req.path.startswith(JOBS_PATH + "/")
        )

    async def dispatch(self, req: RequestInfo, session_id: str, request_id: str) -> ShellResponse:
        def error(status: int, allow: str | None = None) -> ShellResponse:
            response = self._shaper.error(status, req.path, request_id, allow=allow)
            response.headers["Cache-Control"] = "no-store"
            return response

        if req.path in (EXPORT_PATH, JOBS_PATH):
            if req.method != "POST":
                return error(405, allow="POST")
            kind: JobKind = "report_export"
            if req.path == JOBS_PATH:
                if len(req.body) > 512:
                    return error(413)
                try:
                    kind = _JobSubmission.model_validate_json(req.body).kind
                except ValidationError:
                    return error(400)
            job = await self._jobs.submit(session_id, kind)
            return _response(job, created=True) if job else error(429)

        job_id = req.path.removeprefix(JOBS_PATH + "/")
        if not re.fullmatch(r"[0-9a-f]{32}", job_id):
            return error(404)
        if req.method not in ("GET", "HEAD"):
            return error(405, allow="GET, HEAD")
        # Fingerprint/IP attribution alone must not grant access to another browser's job.
        if req.cookies.get(self._cookie_name) != session_id:
            return error(404)
        job = await self._jobs.poll(session_id, job_id, observe=req.method == "GET")
        return _response(job) if job else error(404)
