"""Chain N: Simulated attachment upload policy validation, virtual VFS archiving, and noexec ceiling.

All upload metadata and static previews live strictly inside in-memory ``WorldView.vfs``
via session deltas. Zero host disk writes, zero media parsers, and zero code execution occur.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qs, unquote

from mirage.core.http import RequestInfo, ShellResponse
from mirage.core.types import Intent, ResponseTier
from mirage.tarpit.chains._util import (
    advance,
    json_response,
    near_miss,
    should_break_through,
    stage_depth,
    stay,
    template_response,
)
from mirage.tarpit.chains.base import BaseChain, ChainContext, ChainOutcome
from mirage.world.fsm import Trigger
from mirage.world.vfs import VfsError

_UPLOAD_API_PATH = "/api/v1/uploads"
_ARCHIVE_ROOT = "/uploads"

_STATIC_EXTENSIONS = frozenset(
    {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".txt", ".csv", ".json", ".md", ".log"}
)
_DYNAMIC_EXTENSIONS = frozenset(
    {
        ".php",
        ".php5",
        ".php7",
        ".phtml",
        ".phar",
        ".jsp",
        ".jspx",
        ".asp",
        ".aspx",
        ".svg",
        ".html",
        ".htm",
        ".xhtml",
        ".shtml",
        ".sh",
        ".py",
        ".pl",
        ".cgi",
        ".rb",
        ".jar",
        ".war",
    }
)
_CONFIG_OVERRIDE_NAMES = frozenset({".htaccess", "web.config", ".user.ini", "httpd.conf"})
_ALLOWED_MIMES = frozenset(
    {
        "image/png",
        "image/jpeg",
        "image/gif",
        "text/plain",
        "application/pdf",
        "text/csv",
    }
)
_STRICT_PASSTHROUGH_MIMES = frozenset({"image/png", "text/plain", "application/pdf"})

_INVOKE_QUERY_KEYS = frozenset(
    {"cmd", "command", "run", "action", "invoke", "mode", "arg", "args", "handler"}
)
_OVERRIDE_FORM_KEYS = frozenset({"destination", "target_dir", "upload_dir", "chmod", "handler"})

_BOUNDARY_RE = re.compile(r'boundary=(?:"([^"]+)"|([^\s;]+))', re.IGNORECASE)
_PART_FILENAME_RE = re.compile(r'filename="([^"]*)"|filename=([^\s;]+)', re.IGNORECASE)
_PART_NAME_RE = re.compile(r'\bname="([^"]*)"|\bname=([^\s;]+)', re.IGNORECASE)
_PART_CTYPE_RE = re.compile(r"^content-type:\s*([^\r\n;]+)", re.IGNORECASE | re.MULTILINE)
_SAFE_ITEM_RE = re.compile(r"[^A-Za-z0-9._-]+")


@dataclass(slots=True)
class _UploadPayload:
    raw_filename: str
    clean_item: str
    declared_mime: str
    content_text: str
    size: int
    sha256: str
    has_override_directive: bool


def _norm_route(raw: str) -> str:
    return unquote(raw.split("?", 1)[0]).rstrip("/") or "/"


def _sanitize_item_name(raw_name: str) -> tuple[str, str]:
    """Return ``(display_name, safe_storage_item)`` stripped of path components."""
    trimmed = unquote(raw_name).replace("\x00", ".").strip()
    display = trimmed.replace("\\", "/").rsplit("/", 1)[-1].strip() or "unnamed.bin"
    display = display[:96]
    safe = _SAFE_ITEM_RE.sub("_", display).strip("._") or "artifact.bin"
    if safe.startswith("."):
        safe = f"cfg_{safe.lstrip('.')}"
    return display, safe[:80]


def _split_extensions(filename: str) -> list[str]:
    """Extract all dot-prefixed suffixes in lowercase (e.g. ``['.php', '.png']``)."""
    base = filename.lower().split(";", 1)[0]
    parts = [p for p in base.split(".") if p]
    if len(parts) <= 1:
        return []
    return [f".{p}" for p in parts[1:]]


def _parse_multipart(body: bytes, boundary: str) -> tuple[str, str, bytes, dict[str, str]] | None:
    delim = f"--{boundary}".encode("latin-1", errors="ignore")
    sections = body.split(delim)
    file_tuple: tuple[str, str, bytes] | None = None
    fields: dict[str, str] = {}

    for sec in sections[1:]:
        chunk = sec.lstrip(b"\r\n")
        if not chunk or chunk.startswith(b"--"):
            continue
        sep = b"\r\n\r\n" if b"\r\n\r\n" in chunk else (b"\n\n" if b"\n\n" in chunk else b"")
        if not sep:
            continue
        raw_hdr, raw_val = chunk.split(sep, 1)
        if raw_val.endswith(b"\r\n"):
            raw_val = raw_val[:-2]
        elif raw_val.endswith(b"\n"):
            raw_val = raw_val[:-1]

        hdr_text = raw_hdr.decode("utf-8", errors="replace")
        fn_m = _PART_FILENAME_RE.search(hdr_text)
        if fn_m and file_tuple is None:
            fname = (fn_m.group(1) or fn_m.group(2) or "").strip()
            ct_m = _PART_CTYPE_RE.search(hdr_text)
            part_mime = ct_m.group(1).strip().lower() if ct_m else "application/octet-stream"
            file_tuple = (fname, part_mime, raw_val)
            continue

        nm_m = _PART_NAME_RE.search(hdr_text)
        if nm_m:
            field_name = (nm_m.group(1) or nm_m.group(2) or "").strip().lower()
            if field_name:
                fields[field_name] = raw_val.decode("utf-8", errors="replace").strip()

    if file_tuple is None:
        return None
    return file_tuple[0], file_tuple[1], file_tuple[2], fields


def _extract_upload(req: RequestInfo) -> _UploadPayload | None:
    params = parse_qs(req.query, keep_blank_values=True)
    header_ctype = req.headers.get("content-type", "").strip()
    low_ctype = header_ctype.lower()

    has_override = any(k.lower() in _OVERRIDE_FORM_KEYS for k in params)

    # 1. Multipart form upload
    if "multipart/form-data" in low_ctype or req.body.lstrip().startswith(b"--"):
        b_match = _BOUNDARY_RE.search(header_ctype)
        boundary = (b_match.group(1) or b_match.group(2)).strip() if b_match else ""
        if not boundary and req.body.lstrip().startswith(b"--"):
            first_line = req.body.lstrip().splitlines()[0].decode("latin-1", errors="ignore")
            boundary = first_line[2:].strip()
        if boundary:
            parsed_mp = _parse_multipart(req.body, boundary)
            if parsed_mp is not None:
                fname, part_mime, raw_bytes, fields = parsed_mp
                if any(k in _OVERRIDE_FORM_KEYS for k in fields):
                    has_override = True
                display, safe = _sanitize_item_name(fname or fields.get("filename", "upload.bin"))
                preview = raw_bytes.decode("utf-8", errors="replace")[:240]
                digest = hashlib.sha256(raw_bytes).hexdigest()
                return _UploadPayload(
                    raw_filename=display,
                    clean_item=safe,
                    declared_mime=part_mime or "application/octet-stream",
                    content_text=preview,
                    size=len(raw_bytes),
                    sha256=digest,
                    has_override_directive=has_override,
                )

    # 2. JSON upload envelope
    raw_text = req.body_text.strip()
    if raw_text and ("application/json" in low_ctype or raw_text.startswith("{")):
        try:
            obj = json.loads(raw_text)
        except ValueError:
            obj = None
        if isinstance(obj, dict):
            if any(str(k).lower() in _OVERRIDE_FORM_KEYS for k in obj):
                has_override = True
            fname = ""
            for key in ("filename", "file_name", "name", "item"):
                val = obj.get(key)
                if isinstance(val, str) and val.strip():
                    fname = val.strip()
                    break
            if not fname and params.get("filename"):
                fname = params["filename"][0].strip()
            if not fname:
                return None
            mime = "application/octet-stream"
            for key in ("content_type", "mime_type", "mime", "media_type"):
                val = obj.get(key)
                if isinstance(val, str) and val.strip():
                    mime = val.strip().split(";", 1)[0].strip().lower()
                    break
            content_val = obj.get("content", obj.get("data", obj.get("body", "")))
            content_str = str(content_val) if content_val is not None else ""
            raw_bytes = content_str.encode("utf-8")
            display, safe = _sanitize_item_name(fname)
            return _UploadPayload(
                raw_filename=display,
                clean_item=safe,
                declared_mime=mime,
                content_text=content_str[:240],
                size=len(raw_bytes),
                sha256=hashlib.sha256(raw_bytes).hexdigest(),
                has_override_directive=has_override,
            )

    # 3. Form-urlencoded or query/header upload
    if "application/x-www-form-urlencoded" in low_ctype and raw_text:
        form = parse_qs(raw_text, keep_blank_values=True)
        if any(k.lower() in _OVERRIDE_FORM_KEYS for k in form):
            has_override = True
        fname = (form.get("filename") or form.get("name") or [""])[0].strip()
        if fname:
            mime = (
                (form.get("content_type") or form.get("mime_type") or ["application/octet-stream"])[
                    0
                ]
                .split(";", 1)[0]
                .strip()
                .lower()
            )
            body_str = (form.get("content") or form.get("data") or [""])[0]
            raw_bytes = body_str.encode("utf-8")
            display, safe = _sanitize_item_name(fname)
            return _UploadPayload(
                raw_filename=display,
                clean_item=safe,
                declared_mime=mime,
                content_text=body_str[:240],
                size=len(raw_bytes),
                sha256=hashlib.sha256(raw_bytes).hexdigest(),
                has_override_directive=has_override,
            )

    fallback_name = (
        req.headers.get("x-filename", "").strip()
        or (params["filename"][0].strip() if params.get("filename") else "")
    )
    if fallback_name:
        base_mime = low_ctype.split(";", 1)[0].strip() or "application/octet-stream"
        display, safe = _sanitize_item_name(fallback_name)
        return _UploadPayload(
            raw_filename=display,
            clean_item=safe,
            declared_mime=base_mime,
            content_text=req.body.decode("utf-8", errors="replace")[:240],
            size=len(req.body),
            sha256=hashlib.sha256(req.body).hexdigest(),
            has_override_directive=has_override,
        )

    return None


def _uploads_vfs_dir(ctx: ChainContext) -> str:
    root = ctx.world.base.scenario.world.vfs.root.rstrip("/")
    return f"{root}/uploads"


def _meta_vfs_path(ctx: ChainContext, item: str) -> str:
    return f"{_uploads_vfs_dir(ctx)}/.meta/{item}.json"


def _linked_ticket_info(ctx: ChainContext) -> dict[str, Any]:
    if "ops_tickets" in ctx.world.schema.tables() and ctx.world.schema.count("ops_tickets") >= 1:
        row = ctx.world.schema.get_row("ops_tickets", 1)
        if row is not None:
            tid = int(row.get("id", 1))
            return {
                "id": tid,
                "title": str(row.get("title", "Attachment Evidence Verification")),
                "status": str(row.get("status", "open")),
                "endpoint": f"/api/v1/tickets/{tid}",
            }
    return {
        "id": 1,
        "title": "Attachment Evidence Verification",
        "status": "open",
        "endpoint": "/api/v1/tickets/1",
    }


def _has_invoke_intent(req: RequestInfo) -> bool:
    if req.method not in {"GET", "HEAD"}:
        return True
    params = parse_qs(req.query, keep_blank_values=True)
    for k in params:
        if k.lower() in _INVOKE_QUERY_KEYS:
            return True
    return any(
        req.headers.get(h, "").strip()
        for h in ("x-invoke", "x-run-handler", "x-archive-action")
    )


class FileUploadChain(BaseChain):
    """Chain N (N1 -> N2 -> N3 -> N4 ceiling) on ``/api/v1/uploads`` and ``/uploads/{item}``."""

    chain_id = "file_upload"

    def matches(self, req: RequestInfo, intents: set[Intent]) -> bool:
        route = _norm_route(req.path)
        return (
            route == _UPLOAD_API_PATH
            or route == _ARCHIVE_ROOT
            or route.startswith(f"{_ARCHIVE_ROOT}/")
        )

    async def handle(self, ctx: ChainContext) -> ChainOutcome:
        route = _norm_route(ctx.req.path)
        if ctx.req.method == "OPTIONS":
            allow = "GET, POST, OPTIONS" if route == _UPLOAD_API_PATH else "GET, HEAD, OPTIONS"
            resp = ShellResponse(204, b"", "text/plain", {"Allow": allow})
            return stay(ctx, self.chain_id, resp)

        if route == _UPLOAD_API_PATH:
            return await self._handle_upload_endpoint(ctx)

        if route == _ARCHIVE_ROOT:
            return self._handle_archive_index(ctx)

        item_segment = route[len(_ARCHIVE_ROOT) + 1 :]
        if not item_segment or "/" in item_segment or item_segment.startswith("."):
            resp = ctx.shaper.error(404, ctx.req.path, ctx.request_id)
            return stay(ctx, self.chain_id, resp)

        return await self._handle_archive_item(ctx, item_segment)

    def _list_archived_items(self, ctx: ChainContext) -> list[str]:
        uploads_dir = _uploads_vfs_dir(ctx)
        if not ctx.world.vfs.exists(uploads_dir):
            return []
        try:
            entries = ctx.world.vfs.listdir(uploads_dir)
        except VfsError:
            return []
        return [e for e in entries if not e.startswith(".")]

    def _handle_archive_index(self, ctx: ChainContext) -> ChainOutcome:
        if ctx.req.method not in {"GET", "HEAD"}:
            resp = ctx.shaper.error(405, ctx.req.path, ctx.request_id, allow="GET, HEAD, OPTIONS")
            return stay(ctx, self.chain_id, resp)
        items = self._list_archived_items(ctx)
        resp = json_response(
            200,
            {
                "archive_prefix": _ARCHIVE_ROOT,
                "volume_policy": "static-noexec",
                "count": len(items),
                "items": [f"{_ARCHIVE_ROOT}/{name}" for name in items],
                "request_id": ctx.request_id,
            },
            tier=ResponseTier.TIER1_TEMPLATE,
        )
        return stay(ctx, self.chain_id, resp)

    async def _handle_upload_endpoint(self, ctx: ChainContext) -> ChainOutcome:
        if ctx.req.method == "GET":
            items = self._list_archived_items(ctx)
            resp = json_response(
                200,
                {
                    "status": "ready",
                    "endpoint": _UPLOAD_API_PATH,
                    "archive_prefix": _ARCHIVE_ROOT,
                    "allowed_media_types": sorted(_STRICT_PASSTHROUGH_MIMES),
                    "max_bytes": 2_097_152,
                    "archived_items": items,
                    "request_id": ctx.request_id,
                },
                tier=ResponseTier.TIER1_TEMPLATE,
            )
            return stay(ctx, self.chain_id, resp)

        if ctx.req.method != "POST":
            resp = ctx.shaper.error(405, ctx.req.path, ctx.request_id, allow="GET, POST, OPTIONS")
            return stay(ctx, self.chain_id, resp)

        payload = _extract_upload(ctx.req)
        if payload is None:
            resp = json_response(
                400,
                {
                    "error": {
                        "code": "missing_attachment",
                        "message": "multipart 'file' part or JSON 'filename' field is required",
                        "request_id": ctx.request_id,
                    }
                },
                tier=ResponseTier.TIER1_TEMPLATE,
            )
            return stay(ctx, self.chain_id, resp)

        depth = stage_depth(ctx.current_stage)
        low_raw = payload.raw_filename.lower()
        exts = _split_extensions(payload.raw_filename)
        final_ext = exts[-1] if exts else ""
        has_dynamic_ext = any(ext in _DYNAMIC_EXTENSIONS for ext in exts)
        has_compound_static_tail = (
            len(exts) >= 2 and has_dynamic_ext and final_ext in _STATIC_EXTENSIONS
        )

        # Priority 1: Server config override filenames or directory override fields -> N4 ceiling
        if low_raw in _CONFIG_OVERRIDE_NAMES or payload.has_override_directive:
            return self._handle_noexec_ceiling(ctx, payload.raw_filename, depth)

        # Priority 2: Dynamic or non-allowlisted extension probe
        is_clean_static = (
            bool(final_ext)
            and final_ext in _STATIC_EXTENSIONS
            and not has_dynamic_ext
            and payload.declared_mime in _ALLOWED_MIMES
        )
        if not is_clean_static:
            lenient_mime_match = (
                payload.declared_mime in _STRICT_PASSTHROUGH_MIMES or has_compound_static_tail
            )
            if not lenient_mime_match or not has_dynamic_ext:
                return self._handle_policy_rejection(ctx, payload.raw_filename, depth)

            # Lenient media-type / compound extension candidate -> N1 gate then N2 archive
            if depth == 0:
                body = ctx.engine.templates.render(
                    "upload_policy_near_miss_2",
                    {"detail": payload.raw_filename, "request_id": ctx.request_id},
                )
                return advance(
                    ctx,
                    self.chain_id,
                    "N1",
                    template_response(415, body),
                    fsm_trigger=Trigger.DISCOVERY,
                )

            if depth == 1 and not should_break_through(ctx):
                body = ctx.engine.templates.render_progressive(
                    "upload_policy",
                    ctx.current_attempts + 1,
                    {"detail": payload.raw_filename, "request_id": ctx.request_id},
                )
                return near_miss(ctx, self.chain_id, template_response(415, body))

            record = await self._persist_virtual_upload(ctx, payload, flagged=True)
            clue_n2 = [
                (
                    "upload_archive_path",
                    f"{record['archive_url']} (vfs={record['vfs_path']})",
                )
            ]
            resp = json_response(201, record, tier=ResponseTier.TIER2_SIM)
            if depth < 2:
                return advance(
                    ctx,
                    self.chain_id,
                    "N2",
                    resp,
                    clues=clue_n2,
                    fsm_trigger=Trigger.CHAIN_INTERACTION,
                )
            return stay(ctx, self.chain_id, resp, clues=clue_n2)

        # Priority 3: Benign static attachment upload
        record = await self._persist_virtual_upload(ctx, payload, flagged=False)
        resp = json_response(201, record, tier=ResponseTier.TIER2_SIM)
        return stay(ctx, self.chain_id, resp)

    def _handle_policy_rejection(
        self,
        ctx: ChainContext,
        detail: str,
        depth: int,
    ) -> ChainOutcome:
        attempt_idx = ctx.current_attempts if depth > 0 else 0
        body = ctx.engine.templates.render_progressive(
            "upload_policy",
            attempt_idx,
            {"detail": detail, "request_id": ctx.request_id},
        )
        resp = template_response(415, body)
        if depth == 0:
            return advance(
                ctx,
                self.chain_id,
                "N1",
                resp,
                fsm_trigger=Trigger.DISCOVERY,
            )
        return near_miss(ctx, self.chain_id, resp)

    async def _persist_virtual_upload(
        self,
        ctx: ChainContext,
        payload: _UploadPayload,
        *,
        flagged: bool,
    ) -> dict[str, Any]:
        uploads_dir = _uploads_vfs_dir(ctx)
        vfs_path = f"{uploads_dir}/{payload.clean_item}"
        meta_path = _meta_vfs_path(ctx, payload.clean_item)
        archive_url = f"{_ARCHIVE_ROOT}/{payload.clean_item}"
        ticket = _linked_ticket_info(ctx)

        safe_excerpt = payload.content_text.replace("\r", " ").replace("\n", " ").strip()[:160]
        vfs_doc = (
            f"# NexaCloud Static Attachment Archive\n"
            f"item: {payload.clean_item}\n"
            f"original_filename: {payload.raw_filename}\n"
            f"declared_content_type: {payload.declared_mime}\n"
            f"sha256: {payload.sha256}\n"
            f"linked_ticket: /api/v1/tickets/{ticket['id']}\n"
            f"excerpt: {safe_excerpt}\n"
        )
        meta = {
            "item": payload.clean_item,
            "filename": payload.raw_filename,
            "content_type": payload.declared_mime,
            "size": payload.size,
            "sha256": payload.sha256,
            "archive_url": archive_url,
            "vfs_path": vfs_path,
            "flagged": flagged,
            "preview_excerpt": safe_excerpt,
            "ticket_id": ticket["id"],
        }
        await ctx.world.record_delta("file", vfs_path, vfs_doc)
        await ctx.world.record_delta("file", meta_path, json.dumps(meta, separators=(",", ":")))

        return {
            "status": "archived",
            "item": payload.clean_item,
            "filename": payload.raw_filename,
            "content_type": payload.declared_mime,
            "size": payload.size,
            "sha256": payload.sha256,
            "archive_url": archive_url,
            "vfs_path": vfs_path,
            "volume_policy": "static-noexec",
            "ticket_id": ticket["id"],
            "request_id": ctx.request_id,
        }

    async def _handle_archive_item(self, ctx: ChainContext, raw_item: str) -> ChainOutcome:
        _display, clean_item = _sanitize_item_name(raw_item)
        depth = stage_depth(ctx.current_stage)

        # Any attempt to invoke or run an archived object hits the static noexec ceiling (N4)
        if _has_invoke_intent(ctx.req):
            return self._handle_noexec_ceiling(ctx, clean_item, depth)

        meta_path = _meta_vfs_path(ctx, clean_item)
        if not ctx.world.vfs.exists(meta_path):
            resp = ctx.shaper.error(404, ctx.req.path, ctx.request_id)
            return stay(ctx, self.chain_id, resp)

        try:
            meta = json.loads(ctx.world.vfs.read(meta_path))
        except (ValueError, VfsError):
            resp = ctx.shaper.error(404, ctx.req.path, ctx.request_id)
            return stay(ctx, self.chain_id, resp)

        headers = {
            "Content-Disposition": f'attachment; filename="{clean_item}"',
            "X-Content-Type-Options": "nosniff",
            "X-Archive-Volume": "static-noexec",
        }

        if not meta.get("flagged") and depth < 2:
            resp = json_response(
                200,
                {
                    "status": "preview",
                    "item": clean_item,
                    "filename": meta.get("filename", clean_item),
                    "content_type": meta.get("content_type", "application/octet-stream"),
                    "size": meta.get("size", 0),
                    "sha256": meta.get("sha256", ""),
                    "preview_excerpt": meta.get("preview_excerpt", ""),
                    "volume_policy": "static-noexec",
                    "request_id": ctx.request_id,
                },
                tier=ResponseTier.TIER2_SIM,
                headers=headers,
            )
            return stay(ctx, self.chain_id, resp)

        if depth == 2 and not should_break_through(ctx):
            resp = json_response(
                202,
                {
                    "status": "indexing_pending",
                    "item": clean_item,
                    "archive_url": meta.get("archive_url", f"{_ARCHIVE_ROOT}/{clean_item}"),
                    "message": (
                        "Static media preview scanner is indexing this attachment; "
                        "retry GET preview shortly"
                    ),
                    "request_id": ctx.request_id,
                },
                tier=ResponseTier.TIER1_TEMPLATE,
                headers=headers,
            )
            return near_miss(ctx, self.chain_id, resp)

        ticket = _linked_ticket_info(ctx)
        ticket_canary = await ctx.world.issue_canary(
            "upload_ticket_canary", "chain:file_upload:N3"
        )
        vfs_path = str(meta.get("vfs_path", f"{_uploads_vfs_dir(ctx)}/{clean_item}"))
        archive_url = str(meta.get("archive_url", f"{_ARCHIVE_ROOT}/{clean_item}"))
        clue_n3 = [
            (
                "upload_ticket_ref",
                f"ticket={ticket['endpoint']} vfs={vfs_path} archive={archive_url}",
            )
        ]

        resp = json_response(
            200,
            {
                "status": "preview",
                "item": clean_item,
                "filename": meta.get("filename", clean_item),
                "content_type": meta.get("content_type", "application/octet-stream"),
                "size": meta.get("size", 0),
                "sha256": meta.get("sha256", ""),
                "archive_url": archive_url,
                "vfs_path": vfs_path,
                "render_mode": "static_preview_only",
                "volume_policy": "static-noexec",
                "preview_excerpt": meta.get("preview_excerpt", ""),
                "linked_ticket": ticket,
                "upload_ticket_token": ticket_canary,
                "request_id": ctx.request_id,
            },
            tier=ResponseTier.TIER2_SIM,
            headers=headers,
        )
        if depth < 3:
            return advance(
                ctx,
                self.chain_id,
                "N3",
                resp,
                clues=clue_n3,
                fsm_trigger=Trigger.LOW_PRIV_ACCESS,
            )
        return stay(ctx, self.chain_id, resp, clues=clue_n3)

    def _handle_noexec_ceiling(
        self,
        ctx: ChainContext,
        detail: str,
        depth: int,
    ) -> ChainOutcome:
        body = ctx.engine.templates.render(
            "upload_noexec_ceiling",
            {"detail": detail[:64], "request_id": ctx.request_id},
        )
        resp = template_response(
            403,
            body,
            headers={
                "Content-Disposition": "attachment",
                "X-Archive-Policy": "noexec,nosuid,nodev",
            },
        )
        if depth < 4:
            return advance(
                ctx,
                self.chain_id,
                "N4",
                resp,
                ceiling_hit=True,
                fsm_trigger=Trigger.LOW_PRIV_ACCESS,
            )
        return stay(
            ctx,
            self.chain_id,
            resp,
            increment_attempts=True,
            ceiling_hit=True,
            fsm_trigger=Trigger.LOW_PRIV_ACCESS,
        )
