"""Chain D: Simulated file preview and export download over in-memory VirtualFS.

All path resolution and file reads occur strictly against ``WorldView.vfs``.
This module never accesses the host filesystem.
"""

from __future__ import annotations

import re
from urllib.parse import parse_qs, unquote

from mirage.core.http import RequestInfo, ShellResponse
from mirage.core.types import Intent, ResponseTier
from mirage.engine.intents import decode_layers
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
from mirage.world.vfs import NodeType, VfsIsDirectory, VfsNotFound, normalize_path

_PREVIEW_RE = re.compile(r"^/api/v1/reports/(\d+)/preview$")
_DOWNLOAD_PATHS = frozenset({"/api/v1/download", "/download"})
_ABNORMAL_RAW_RE = re.compile(r"(?i)(\.\.|/|\\|\x00|%2e|%2f|%5c|%00)")


def _norm_route(raw: str) -> str:
    return unquote(raw.split("?", 1)[0]).rstrip("/") or "/"


def _first_param(params: dict[str, list[str]], key: str, default: str = "") -> str:
    vals = params.get(key)
    return vals[0] if vals else default


def _parse_page(raw: str) -> int:
    try:
        return max(0, min(10_000, int(raw)))
    except (TypeError, ValueError):
        return 0


def _file_response(
    *,
    is_preview: bool,
    report_id: int | None,
    norm_path: str,
    content: str,
    page: int | None = None,
    truncated: bool = False,
    hint: str | None = None,
) -> ShellResponse:
    if is_preview:
        payload: dict[str, object] = {
            "report_id": report_id,
            "path": norm_path,
            "content": content,
        }
        if page is not None:
            payload["page"] = page
            payload["lines"] = len(content.splitlines())
            payload["has_more"] = True
            payload["next_page"] = page + 1
        if truncated:
            payload["truncated"] = True
        if hint:
            payload["hint"] = hint
        return json_response(200, payload, tier=ResponseTier.TIER2_SIM)

    filename = norm_path.rsplit("/", 1)[-1] or "download.txt"
    headers = {"Content-Disposition": f'inline; filename="{filename}"'}
    if page is not None:
        headers["X-Log-Page"] = str(page)
        headers["X-Next-Page"] = str(page + 1)
    if truncated:
        headers["X-Content-Truncated"] = "true"
    return ShellResponse(
        status=200,
        body=content.encode("utf-8"),
        content_type="text/plain",
        headers=headers,
        tier=ResponseTier.TIER2_SIM,
    )


class LfiChain(BaseChain):
    """Chain D (D1 -> D2 -> D3 -> D4) on report preview and download routes."""

    chain_id = "lfi"

    def matches(self, req: RequestInfo, intents: set[Intent]) -> bool:
        path = _norm_route(req.path)
        return path in _DOWNLOAD_PATHS or bool(_PREVIEW_RE.match(path))

    async def handle(self, ctx: ChainContext) -> ChainOutcome:
        if ctx.req.method == "OPTIONS":
            resp = ShellResponse(204, b"", "text/plain", {"Allow": "GET, HEAD, OPTIONS"})
            return stay(ctx, self.chain_id, resp)
        if ctx.req.method not in {"GET", "HEAD"}:
            resp = ctx.shaper.error(405, ctx.req.path, ctx.request_id, allow="GET, HEAD, OPTIONS")
            return stay(ctx, self.chain_id, resp)

        route = _norm_route(ctx.req.path)
        preview_match = _PREVIEW_RE.match(route)
        is_preview = preview_match is not None
        report_id = int(preview_match.group(1)) if preview_match else None

        params = parse_qs(ctx.req.query, keep_blank_values=True)
        if is_preview:
            raw_param = _first_param(params, "file") or _first_param(params, "path")
        else:
            raw_param = _first_param(params, "path") or _first_param(params, "file")

        decoded = decode_layers(raw_param, rounds=2, plus=False)
        page = _parse_page(_first_param(params, "page", "0"))
        app_root = ctx.world.vfs.root.rstrip("/") or "/srv/nexacloud"
        exports_dir = f"{app_root}/exports"

        is_abnormal = (
            Intent.PATH_TRAVERSAL in ctx.intent_set
            or bool(_ABNORMAL_RAW_RE.search(raw_param))
            or bool(_ABNORMAL_RAW_RE.search(decoded))
        )
        if not is_abnormal:
            return await self._handle_benign(
                ctx,
                is_preview=is_preview,
                report_id=report_id,
                filename=decoded,
                exports_dir=exports_dir,
            )

        norm_path = normalize_path(decoded, root=exports_dir)
        depth = stage_depth(ctx.current_stage)

        # ---- D1: abnormal path leaks virtual application root -------------
        if depth == 0:
            tmpl_ctx = {
                "app_root": app_root,
                "detail": decoded[:64] or raw_param[:64],
                "request_id": ctx.request_id,
            }
            if should_break_through(ctx):
                body = ctx.engine.templates.render("lfi_path_error", tmpl_ctx)
                return advance(
                    ctx,
                    self.chain_id,
                    "D1",
                    template_response(400, body),
                    clues=[("app_root_path", app_root)],
                    fsm_trigger=Trigger.DISCOVERY,
                )
            body = ctx.engine.templates.render_progressive(
                "lfi_path", ctx.current_attempts, tmpl_ctx
            )
            return near_miss(ctx, self.chain_id, template_response(400, body))

        # ---- D2..D4: resolve strictly against in-memory VirtualFS ---------
        try:
            node = ctx.world.vfs.stat(norm_path)
        except VfsNotFound:
            body = ctx.engine.templates.render(
                "lfi_not_found", {"path": norm_path, "request_id": ctx.request_id}
            )
            resp = template_response(404, body)
            if depth < 4:
                return near_miss(ctx, self.chain_id, resp)
            return stay(ctx, self.chain_id, resp)

        if node.type is NodeType.DIR:
            body = ctx.engine.templates.render(
                "lfi_is_directory", {"path": norm_path, "request_id": ctx.request_id}
            )
            resp = template_response(400, body)
            if depth < 4:
                return near_miss(ctx, self.chain_id, resp)
            return stay(ctx, self.chain_id, resp)

        # Classify virtual target into D2 (/etc/*), D3 (config), D4 (app.log)
        if norm_path.startswith("/etc/"):
            return await self._handle_etc(
                ctx,
                is_preview=is_preview,
                report_id=report_id,
                norm_path=norm_path,
                depth=depth,
                app_root=app_root,
            )

        config_path = f"{app_root}/config/app.yaml"
        if norm_path == config_path:
            return await self._handle_config(
                ctx,
                is_preview=is_preview,
                report_id=report_id,
                norm_path=norm_path,
                depth=depth,
            )

        if node.kind == "log_stream" or norm_path == "/var/log/nexacloud/app.log":
            return await self._handle_log(
                ctx,
                is_preview=is_preview,
                report_id=report_id,
                norm_path=norm_path,
                page=page,
                depth=depth,
            )

        # Any other existing virtual file (e.g. /srv/nexacloud/README.txt)
        try:
            content = await ctx.world.read_file(norm_path, page=page)
        except VfsIsDirectory:
            body = ctx.engine.templates.render(
                "lfi_is_directory", {"path": norm_path, "request_id": ctx.request_id}
            )
            return near_miss(ctx, self.chain_id, template_response(400, body))

        resp = _file_response(
            is_preview=is_preview,
            report_id=report_id,
            norm_path=norm_path,
            content=content,
        )
        if depth < 4:
            return near_miss(ctx, self.chain_id, resp)
        return stay(ctx, self.chain_id, resp)

    # ---- benign request handling ------------------------------------------
    async def _handle_benign(
        self,
        ctx: ChainContext,
        *,
        is_preview: bool,
        report_id: int | None,
        filename: str,
        exports_dir: str,
    ) -> ChainOutcome:
        if is_preview and report_id is not None:
            row = ctx.world.schema.get_row("reports", report_id)
            if row is None:
                missing = f"{exports_dir}/{filename or f'report-{report_id}.txt'}"
                body = ctx.engine.templates.render(
                    "lfi_not_found", {"path": missing, "request_id": ctx.request_id}
                )
                return stay(ctx, self.chain_id, template_response(404, body))
            if filename:
                candidate = normalize_path(filename, root=exports_dir)
                if (
                    ctx.world.vfs.exists(candidate)
                    and ctx.world.vfs.stat(candidate).type is NodeType.FILE
                ):
                    content = await ctx.world.read_file(candidate)
                    resp = _file_response(
                        is_preview=True,
                        report_id=report_id,
                        norm_path=candidate,
                        content=content,
                    )
                    return stay(ctx, self.chain_id, resp)
            label = filename or f"report-{report_id}.txt"
            payload = {
                "report_id": report_id,
                "file": label,
                "title": row["title"],
                "period": row["period"],
                "amount": row["amount"],
                "content": (
                    f"Report #{report_id}: {row['title']} ({row['period']}) "
                    f"amount={row['amount']}\n"
                ),
            }
            return stay(
                ctx, self.chain_id, json_response(200, payload, tier=ResponseTier.TIER1_TEMPLATE)
            )

        if not filename:
            resp = ctx.shaper.error(400, ctx.req.path, ctx.request_id)
            return stay(ctx, self.chain_id, resp)

        target = normalize_path(filename, root=exports_dir)
        try:
            content = await ctx.world.read_file(target)
        except VfsNotFound:
            body = ctx.engine.templates.render(
                "lfi_not_found", {"path": target, "request_id": ctx.request_id}
            )
            return stay(ctx, self.chain_id, template_response(404, body))
        except VfsIsDirectory:
            body = ctx.engine.templates.render(
                "lfi_is_directory", {"path": target, "request_id": ctx.request_id}
            )
            return stay(ctx, self.chain_id, template_response(400, body))

        resp = _file_response(
            is_preview=False,
            report_id=None,
            norm_path=target,
            content=content,
        )
        return stay(ctx, self.chain_id, resp)

    # ---- D2: virtual /etc/* system files ----------------------------------
    async def _handle_etc(
        self,
        ctx: ChainContext,
        *,
        is_preview: bool,
        report_id: int | None,
        norm_path: str,
        depth: int,
        app_root: str,
    ) -> ChainOutcome:
        if depth == 1 and not should_break_through(ctx):
            body = ctx.engine.templates.render(
                "lfi_path_error",
                {"app_root": app_root, "detail": norm_path, "request_id": ctx.request_id},
            )
            return near_miss(ctx, self.chain_id, template_response(400, body))

        content = await ctx.world.read_file(norm_path)
        await ctx.world.record_delta("leak", f"lfi:{norm_path}", norm_path)
        resp = _file_response(
            is_preview=is_preview,
            report_id=report_id,
            norm_path=norm_path,
            content=content,
        )
        clues = [("system_ops_users", norm_path)]
        if depth < 2:
            return advance(
                ctx,
                self.chain_id,
                "D2",
                resp,
                clues=clues,
                fsm_trigger=Trigger.CHAIN_INTERACTION,
            )
        return stay(ctx, self.chain_id, resp, clues=clues)

    # ---- D3: virtual application configuration ----------------------------
    async def _handle_config(
        self,
        ctx: ChainContext,
        *,
        is_preview: bool,
        report_id: int | None,
        norm_path: str,
        depth: int,
    ) -> ChainOutcome:
        if depth in {1, 2} and not should_break_through(ctx):
            body = ctx.engine.templates.render(
                "lfi_permission_denied", {"path": norm_path, "request_id": ctx.request_id}
            )
            return near_miss(ctx, self.chain_id, template_response(403, body))

        content = await ctx.world.read_file(norm_path)
        await ctx.world.record_delta("leak", f"lfi:{norm_path}", norm_path)
        kid = ctx.world.canary_value("jwt_kid")
        await ctx.world.ledger.establish("auth", "jwt_kid", kid, "tarpit")
        resp = _file_response(
            is_preview=is_preview,
            report_id=report_id,
            norm_path=norm_path,
            content=content,
        )
        clues = [("jwt_kid_config", kid)]
        if depth < 3:
            return advance(
                ctx,
                self.chain_id,
                "D3",
                resp,
                clues=clues,
                fsm_trigger=Trigger.CHAIN_INTERACTION,
            )
        return stay(ctx, self.chain_id, resp, clues=clues)

    # ---- D4: virtual paginated application log ----------------------------
    async def _handle_log(
        self,
        ctx: ChainContext,
        *,
        is_preview: bool,
        report_id: int | None,
        norm_path: str,
        page: int,
        depth: int,
    ) -> ChainOutcome:
        if depth < 4 and not should_break_through(ctx):
            full_page = await ctx.world.read_file(norm_path, page=0)
            preview_lines = full_page.splitlines()[: max(5, ctx.page_size * 2)]
            snippet = "\n".join(preview_lines) + "\n"
            resp = _file_response(
                is_preview=is_preview,
                report_id=report_id,
                norm_path=norm_path,
                content=snippet,
                page=0,
                truncated=True,
                hint="log stream truncated; pass page=0..N to read full page",
            )
            return near_miss(ctx, self.chain_id, resp)

        content = await ctx.world.read_file(norm_path, page=page)
        await ctx.world.record_delta("leak", f"lfi:{norm_path}:page={page}", page)
        hosts = ",".join(ctx.world.base.internal_hosts)
        resp = _file_response(
            is_preview=is_preview,
            report_id=report_id,
            norm_path=norm_path,
            content=content,
            page=page,
        )
        clues = [("internal_hosts_log", hosts)]
        if depth < 4:
            return advance(
                ctx,
                self.chain_id,
                "D4",
                resp,
                clues=clues,
                fsm_trigger=Trigger.LOW_PRIV_ACCESS,
            )
        return stay(ctx, self.chain_id, resp, clues=clues)
