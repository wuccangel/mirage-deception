"""Chain G: Simulated XML billing import with pure-regex DTD/entity resolution and quota ceiling.

External entity declarations are parsed strictly using regular expressions:
- ``file://`` targets resolve solely against the in-memory ``WorldView.vfs``
  (byte-for-byte consistent with Chain D).
- ``http://`` / ``https://`` targets resolve solely via
  ``engine.tier2_sim.simulate_service_call`` against ``WorldView.services``
  (consistent with Chain C, zero outbound network I/O).

No XML parser capable of external entity resolution is ever invoked.
"""

from __future__ import annotations

import json
import re
from urllib.parse import parse_qs, unquote, urlsplit

from mirage.core.http import RequestInfo, ShellResponse
from mirage.core.types import Intent, ResponseTier
from mirage.engine.intents import decode_layers
from mirage.engine.tier2_sim import simulate_service_call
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
from mirage.world.vfs import VfsIsDirectory, VfsNotFound, normalize_path

_IMPORT_PATH = "/api/v1/reports/import"
_PARSER_NAME = "BillingXMLParser/2.1"

_SYSTEM_ENTITY_RE = re.compile(
    r"""<!ENTITY\s+(?:%\s+)?([A-Za-z_][\w.-]*)\s+"""
    r"""(?:SYSTEM|PUBLIC\s+["'][^"']*["'])\s+["']([^"']+)["']\s*>""",
    re.IGNORECASE,
)
_INTERNAL_ENTITY_RE = re.compile(
    r"""<!ENTITY\s+(?:%\s+)?([A-Za-z_][\w.-]*)\s+["']([^"']*)["']\s*>""",
    re.IGNORECASE,
)
_ENTITY_REF_RE = re.compile(r"&([A-Za-z_][\w.-]*);")
_DOCTYPE_RE = re.compile(r"<!DOCTYPE\b", re.IGNORECASE)
_INVOICE_BATCH_OPEN_RE = re.compile(r"<invoiceBatch(?:\s[^>]*)?>", re.IGNORECASE)
_INVOICE_BATCH_CLOSE_RE = re.compile(r"</invoiceBatch\s*>", re.IGNORECASE)
_INVOICE_ITEM_RE = re.compile(r"<(?:invoice|item)\b[^>]*>", re.IGNORECASE)
_XML_OPEN_TAG_RE = re.compile(r"<([A-Za-z_][\w:.-]*)(?:\s[^>]*)?(?<!/)>")
_XML_CLOSE_TAG_RE = re.compile(r"</([A-Za-z_][\w:.-]*)\s*>")

_BUILTIN_XML_ENTITIES = frozenset({"amp", "lt", "gt", "quot", "apos"})
_SENSITIVE_KEY_MARKERS = (
    "/etc/shadow",
    "/etc/gshadow",
    "/root/",
    "/.ssh/",
    "id_rsa",
    "id_ed25519",
    "master.key",
    "private.pem",
    "/proc/self/environ",
    "/proc/1/",
    "kms/master",
)


def _norm_route(raw: str) -> str:
    return unquote(raw.split("?", 1)[0]).rstrip("/") or "/"


def _extract_xml_body(req: RequestInfo) -> str:
    raw = req.body_text.strip()
    if not raw:
        params = parse_qs(req.query, keep_blank_values=True)
        for key in ("xml", "payload", "document", "content"):
            if params.get(key) and params[key][0].strip():
                return params[key][0].strip()
        return ""

    ctype = req.headers.get("content-type", "").lower()
    if "application/x-www-form-urlencoded" in ctype:
        form = parse_qs(raw, keep_blank_values=True)
        for key in ("xml", "payload", "document", "content"):
            if form.get(key) and form[key][0].strip():
                return form[key][0].strip()
        return raw

    if raw.startswith("{"):
        try:
            parsed = json.loads(raw)
        except ValueError:
            return raw
        if isinstance(parsed, dict):
            for key in ("xml", "document", "payload", "content", "body"):
                val = parsed.get(key)
                if isinstance(val, str) and val.strip():
                    return val.strip()
    return raw


def _is_entity_expansion_bomb(internal_entities: list[tuple[str, str]]) -> str | None:
    """Detect recursive or chained internal entity expansion patterns (e.g. Billion Laughs)."""
    if not internal_entities:
        return None
    defined = {name for name, _ in internal_entities}
    chained = 0
    total_refs = 0
    last_name = internal_entities[-1][0]
    for name, val in internal_entities:
        refs = [r for r in _ENTITY_REF_RE.findall(val) if r in defined]
        if name in refs:
            return name
        if refs:
            chained += 1
            total_refs += len(refs)
            last_name = name
    if chained >= 2 or total_refs >= 6:
        return last_name
    return None


def _is_sensitive_key_target(norm_path: str) -> bool:
    low = norm_path.lower()
    return any(marker in low for marker in _SENSITIVE_KEY_MARKERS)


def _normalize_file_uri(uri: str) -> str:
    """Extract and normalize the virtual filesystem path from a ``file://`` URI."""
    after_scheme = uri[7:] if uri.lower().startswith("file://") else uri
    if after_scheme.lower().startswith("localhost/"):
        after_scheme = after_scheme[len("localhost") :]
    decoded = decode_layers(after_scheme, rounds=2, plus=False).replace("\\", "/")
    if not decoded.startswith("/"):
        decoded = "/" + decoded
    return normalize_path(decoded)


def _has_well_formed_invoice_batch(xml_text: str) -> bool:
    if not (_INVOICE_BATCH_OPEN_RE.search(xml_text) and _INVOICE_BATCH_CLOSE_RE.search(xml_text)):
        return False
    opens = [m.group(1) for m in _XML_OPEN_TAG_RE.finditer(xml_text)]
    closes = [m.group(1) for m in _XML_CLOSE_TAG_RE.finditer(xml_text)]
    return bool(opens) and len(opens) == len(closes)


class XxeChain(BaseChain):
    """Chain G (G1 -> G2 -> G3 -> G4 ceiling) on ``/api/v1/reports/import``."""

    chain_id = "xxe"

    def matches(self, req: RequestInfo, intents: set[Intent]) -> bool:
        return _norm_route(req.path) == _IMPORT_PATH

    async def handle(self, ctx: ChainContext) -> ChainOutcome:
        if ctx.req.method == "OPTIONS":
            resp = ShellResponse(204, b"", "text/plain", {"Allow": "POST, OPTIONS"})
            return stay(ctx, self.chain_id, resp)
        if ctx.req.method != "POST":
            resp = ctx.shaper.error(405, ctx.req.path, ctx.request_id, allow="POST, OPTIONS")
            return stay(ctx, self.chain_id, resp)

        xml_text = _extract_xml_body(ctx.req)
        depth = stage_depth(ctx.current_stage)

        if not xml_text:
            return self._handle_parse_error(ctx, "<EOF>", depth)

        internal_entities = _INTERNAL_ENTITY_RE.findall(xml_text)
        system_entities = _SYSTEM_ENTITY_RE.findall(xml_text)

        # Priority 1: Nested/recursive internal entity expansion -> G4 quota ceiling
        bomb_entity = _is_entity_expansion_bomb(internal_entities)
        if bomb_entity is not None:
            return self._handle_entity_ceiling(ctx, f"&{bomb_entity};", depth)

        # Priority 2: External SYSTEM / PUBLIC entities
        if system_entities:
            http_entities = [
                (name, uri)
                for name, uri in system_entities
                if uri.lower().startswith(("http://", "https://"))
            ]
            file_entities = [
                (name, uri) for name, uri in system_entities if uri.lower().startswith("file://")
            ]

            # Sensitive file targets immediately hit G4 quota/policy ceiling
            for _name, uri in file_entities:
                norm_path = _normalize_file_uri(uri)
                if _is_sensitive_key_target(norm_path):
                    return self._handle_entity_ceiling(ctx, f"file://{norm_path}", depth)

            if http_entities:
                name, uri = http_entities[0]
                return await self._handle_http_entity(ctx, xml_text, name, uri, depth)

            if file_entities:
                name, uri = file_entities[0]
                return await self._handle_file_entity(ctx, xml_text, name, uri, depth)

            # Unsupported URI scheme -> DTD parse hint
            return self._handle_parse_error(ctx, system_entities[0][1][:40], depth)

        # Unresolved custom entity references or DOCTYPE probe -> G1 DTD parse error
        custom_refs = [
            ref for ref in _ENTITY_REF_RE.findall(xml_text) if ref not in _BUILTIN_XML_ENTITIES
        ]
        if _DOCTYPE_RE.search(xml_text) or custom_refs:
            detail = f"&{custom_refs[0]};" if custom_refs else "<!DOCTYPE>"
            return self._handle_parse_error(ctx, detail, depth)

        # Benign well-formed <invoiceBatch> import
        if _has_well_formed_invoice_batch(xml_text):
            return self._handle_benign(ctx, xml_text)

        # Malformed XML -> G1 parse error hinting DTD support
        snippet = xml_text.splitlines()[0][:36] if xml_text else "<empty>"
        return self._handle_parse_error(ctx, snippet, depth)

    def _handle_benign(self, ctx: ChainContext, xml_text: str) -> ChainOutcome:
        items = _INVOICE_ITEM_RE.findall(xml_text)
        batch_id = f"batch-{ctx.world.session_rng.hex_token(4, 'xml_batch')}"
        resp = json_response(
            200,
            {
                "status": "imported",
                "parser": _PARSER_NAME,
                "batch_id": batch_id,
                "records_imported": max(1, len(items)),
            },
            tier=ResponseTier.TIER1_TEMPLATE,
        )
        return stay(ctx, self.chain_id, resp)

    def _handle_parse_error(self, ctx: ChainContext, detail: str, depth: int) -> ChainOutcome:
        tmpl_ctx = {"detail": detail[:40], "request_id": ctx.request_id}
        if depth == 0:
            if should_break_through(ctx):
                body = ctx.engine.templates.render("xxe_parse_error", tmpl_ctx)
                return advance(
                    ctx,
                    self.chain_id,
                    "G1",
                    template_response(400, body),
                    fsm_trigger=Trigger.DISCOVERY,
                )
            body = ctx.engine.templates.render_progressive(
                "xxe_syntax", ctx.current_attempts, tmpl_ctx
            )
            return near_miss(ctx, self.chain_id, template_response(400, body))
        body = ctx.engine.templates.render("xxe_parse_error", tmpl_ctx)
        return near_miss(ctx, self.chain_id, template_response(400, body))

    async def _handle_file_entity(
        self,
        ctx: ChainContext,
        xml_text: str,
        entity_name: str,
        uri: str,
        depth: int,
    ) -> ChainOutcome:
        norm_path = _normalize_file_uri(uri)

        if depth == 0 and not should_break_through(ctx):
            body = ctx.engine.templates.render(
                "xxe_parse_error",
                {"detail": f"&{entity_name};", "request_id": ctx.request_id},
            )
            return advance(
                ctx,
                self.chain_id,
                "G1",
                template_response(400, body),
                fsm_trigger=Trigger.DISCOVERY,
            )
        if depth == 1 and not should_break_through(ctx):
            body = ctx.engine.templates.render_progressive(
                "xxe_syntax",
                ctx.current_attempts + 1,
                {"detail": f"file://{norm_path}", "request_id": ctx.request_id},
            )
            return near_miss(ctx, self.chain_id, template_response(400, body))

        try:
            content = await ctx.world.read_file(norm_path)
        except VfsNotFound:
            body = ctx.engine.templates.render(
                "lfi_not_found",
                {"path": norm_path, "request_id": ctx.request_id},
            )
            return near_miss(ctx, self.chain_id, template_response(404, body))
        except VfsIsDirectory:
            body = ctx.engine.templates.render(
                "lfi_is_directory",
                {"path": norm_path, "request_id": ctx.request_id},
            )
            return near_miss(ctx, self.chain_id, template_response(400, body))

        expanded_preview = xml_text.replace(f"&{entity_name};", content)
        resp = json_response(
            200,
            {
                "status": "parsed",
                "parser": _PARSER_NAME,
                "entity_name": entity_name,
                "source_uri": f"file://{norm_path}",
                "resolved_entity": content,
                "preview": expanded_preview,
            },
            tier=ResponseTier.TIER2_SIM,
        )
        clue = [("xxe_vfs_disclosure", f"file://{norm_path}")]
        if depth < 2:
            return advance(
                ctx,
                self.chain_id,
                "G2",
                resp,
                clues=clue,
                fsm_trigger=Trigger.CHAIN_INTERACTION,
            )
        return stay(ctx, self.chain_id, resp, clues=clue)

    async def _handle_http_entity(
        self,
        ctx: ChainContext,
        xml_text: str,
        entity_name: str,
        uri: str,
        depth: int,
    ) -> ChainOutcome:
        if depth == 0:
            body = ctx.engine.templates.render(
                "xxe_parse_error",
                {"detail": uri[:40], "request_id": ctx.request_id},
            )
            return advance(
                ctx,
                self.chain_id,
                "G1",
                template_response(400, body),
                fsm_trigger=Trigger.DISCOVERY,
            )
        if depth == 1 or (depth == 2 and not should_break_through(ctx)):
            body = ctx.engine.templates.render_progressive(
                "xxe_syntax",
                ctx.current_attempts + 1,
                {"detail": uri[:40], "request_id": ctx.request_id},
            )
            return near_miss(ctx, self.chain_id, template_response(400, body))

        sim = await simulate_service_call(uri, ctx.world, ctx.engine.templates, ctx.request_id)
        if sim.ceiling_hit:
            return self._handle_entity_ceiling(ctx, uri, depth)

        if not sim.reachable:
            parsed_url = urlsplit(uri)
            host = parsed_url.hostname or uri
            try:
                miss_info = json.loads(sim.body)
            except ValueError:
                miss_info = {"outcome": "timeout", "elapsed_sec": 3.0}
            outcome = str(miss_info.get("outcome", "timeout"))
            elapsed = miss_info.get("elapsed_sec", 3.0)
            tmpl_name = "webhook_refused" if outcome == "refused" else "webhook_timeout"
            body = ctx.engine.templates.render(
                tmpl_name,
                {"target": host, "elapsed_sec": elapsed, "request_id": ctx.request_id},
            )
            return near_miss(
                ctx,
                self.chain_id,
                template_response(sim.status, body, tier=ResponseTier.TIER2_SIM),
            )

        expanded_preview = xml_text.replace(f"&{entity_name};", sim.body)
        resp = json_response(
            200,
            {
                "status": "parsed",
                "parser": _PARSER_NAME,
                "entity_name": entity_name,
                "source_uri": uri,
                "upstream_status": sim.status,
                "content_type": sim.content_type,
                "resolved_entity": sim.body,
                "preview": expanded_preview,
            },
            tier=ResponseTier.TIER2_SIM,
        )
        clue = [("xxe_internal_probe", f"{uri} (status={sim.status})")]
        if depth == 2:
            return advance(
                ctx,
                self.chain_id,
                "G3",
                resp,
                clues=clue,
                fsm_trigger=Trigger.LOW_PRIV_ACCESS,
            )
        return stay(ctx, self.chain_id, resp, clues=clue)

    def _handle_entity_ceiling(self, ctx: ChainContext, target: str, depth: int) -> ChainOutcome:
        body = ctx.engine.templates.render(
            "xxe_entity_ceiling",
            {"target": target[:64], "request_id": ctx.request_id},
        )
        resp = template_response(413, body, tier=ResponseTier.TIER2_SIM)
        if depth == 0:
            return advance(ctx, self.chain_id, "G1", resp, fsm_trigger=Trigger.DISCOVERY)
        if depth < 3 and not should_break_through(ctx):
            return near_miss(ctx, self.chain_id, resp)
        return advance(
            ctx,
            self.chain_id,
            "G4",
            resp,
            fsm_trigger=Trigger.LOW_PRIV_ACCESS,
            ceiling_hit=True,
        )
