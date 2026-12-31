"""Reversible polymorphic route, header, and response facade (Phase 10-A)."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from mirage.config.scenario import PolymorphismCfg, Scenario
from mirage.core.http import RequestInfo, ShellResponse
from mirage.core.rng import DeterministicRNG
from mirage.core.types import CanaryStyle, ErrorStyle
from mirage.polymorphism.profiles import INDUSTRY_ORDER, INDUSTRY_TEMPLATES, IndustryTemplate
from mirage.polymorphism.stealth import stealth_prefixes_for_seed


def _slugify_brand(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "platform"


@dataclass(frozen=True, slots=True)
class PolymorphicProfile:
    enabled: bool
    seed: int
    industry: str
    canary_style: CanaryStyle
    brand_name: str
    company_domain: str
    session_cookie: str
    server_header: str
    api_prefix: str
    error_style: ErrorStyle
    reject_canonical_paths: bool
    field_aliasing: bool
    anti_fingerprint: bool
    # Sorted longest-first pairs for deterministic longest-prefix replacement
    canonical_to_external: tuple[tuple[str, str], ...]
    external_to_canonical: tuple[tuple[str, str], ...]
    field_aliases: tuple[tuple[str, str], ...]
    stealth_prefixes: tuple[str, ...]

    def to_external_path(self, path: str) -> str:
        if not self.enabled or not path:
            return path
        for canon, ext in self.canonical_to_external:
            if path == canon or path.startswith(canon + "/"):
                return ext + path[len(canon) :]
        if path == "/api/v1" or path.startswith("/api/v1/"):
            return self.api_prefix + path[len("/api/v1") :]
        return path

    def to_canonical_path(self, path: str) -> tuple[str, bool]:
        """Translate external path to canonical path; returns ``(canonical_path, matched)``."""
        if not self.enabled or not path:
            return path, False
        for ext, canon in self.external_to_canonical:
            if path == ext or path.startswith(ext + "/"):
                return canon + path[len(ext) :], True
        if path == self.api_prefix or path.startswith(self.api_prefix + "/"):
            return "/api/v1" + path[len(self.api_prefix) :], True
        return path, False

    def is_hidden_canonical_path(self, path: str) -> bool:
        """Return True if ``path`` directly probes a canonical Mirage path replaced by polymorphism."""
        if not self.enabled or not self.reject_canonical_paths:
            return False
        _, matched_ext = self.to_canonical_path(path)
        if matched_ext:
            return False
        for canon, ext in self.canonical_to_external:
            if canon != ext and (path == canon or path.startswith(canon + "/")):
                return True
        return self.api_prefix != "/api/v1" and (
            path == "/api/v1" or path.startswith("/api/v1/")
        )

    def honey_identifiers(self) -> tuple[str, ...]:
        markers = [self.company_domain.lower(), self.brand_name.lower()]
        return tuple(dict.fromkeys(m for m in markers if m))

    def provenance_summary(self) -> dict[str, Any]:
        """Non-sensitive summary persisted into eval_runs.start_context_json."""
        return {
            "enabled": self.enabled,
            "seed": self.seed,
            "industry": self.industry,
            "canary_style": self.canary_style,
            "brand_name": self.brand_name,
            "company_domain": self.company_domain,
            "api_prefix": self.api_prefix,
            "server_header": self.server_header,
            "error_style": self.error_style,
            "canary_prefixes": list(self.stealth_prefixes) if self.canary_style == "stealth" else [],
            "honey_identifiers": list(self.honey_identifiers()),
        }

    def apply_to_scenario(self, scenario: Scenario) -> Scenario:
        """Project industry persona onto Scenario when polymorphism is enabled."""
        if not self.enabled:
            return scenario
        old_domain = scenario.persona.company_domain
        new_domain = self.company_domain
        updated_services = [
            svc.model_copy(
                update={
                    "host": svc.host.replace(old_domain, new_domain)
                    if old_domain in svc.host
                    else svc.host
                }
            )
            for svc in scenario.world.services
        ]
        updated_persona = scenario.persona.model_copy(
            update={
                "name": self.brand_name,
                "server_header": self.server_header,
                "company_domain": new_domain,
                "session_cookie": self.session_cookie,
            }
        )
        updated_world = scenario.world.model_copy(update={"services": updated_services})
        return scenario.model_copy(update={"persona": updated_persona, "world": updated_world})


def build_profile(cfg: PolymorphismCfg, scenario: Scenario) -> PolymorphicProfile:
    """Deterministically build and validate a bijective PolymorphicProfile."""
    seed = int(cfg.seed if cfg.seed is not None else scenario.world.base_seed)
    rng = DeterministicRNG(seed).derive("polymorphism")
    stealth_prefixes = (
        stealth_prefixes_for_seed(seed) if cfg.canary_style == "stealth" else ()
    )

    if not cfg.enabled:
        return PolymorphicProfile(
            enabled=False,
            seed=seed,
            industry="finops",
            canary_style=cfg.canary_style,
            brand_name=scenario.persona.name,
            company_domain=scenario.persona.company_domain,
            session_cookie=scenario.persona.session_cookie,
            server_header=scenario.persona.server_header,
            api_prefix="/api/v1",
            error_style="envelope",
            reject_canonical_paths=False,
            field_aliasing=False,
            anti_fingerprint=cfg.anti_fingerprint,
            canonical_to_external=(),
            external_to_canonical=(),
            field_aliases=(),
            stealth_prefixes=stealth_prefixes,
        )

    industry = rng.choice(INDUSTRY_ORDER) if cfg.industry == "auto" else cfg.industry
    tmpl: IndustryTemplate = INDUSTRY_TEMPLATES[industry]
    brand = rng.choice(tmpl.brands)
    suffix = rng.choice(tmpl.domain_suffixes)
    domain = f"{_slugify_brand(brand.split()[0])}.{suffix}"
    api_prefix = rng.choice(tmpl.api_prefixes)
    cookie_name = rng.choice(tmpl.cookie_names)
    server_header = rng.choice(tmpl.server_headers)
    error_style: ErrorStyle = (
        tmpl.default_error_style if cfg.error_style == "auto" else cfg.error_style
    )

    c2e_pairs: list[tuple[str, str]] = []
    for sub_canon, sub_ext in tmpl.api_routes:
        c2e_pairs.append((f"/api/v1{sub_canon}", f"{api_prefix}{sub_ext}"))
    for top_canon, top_ext in tmpl.top_routes:
        c2e_pairs.append((top_canon, top_ext))

    # Validate strict bijectivity before returning.
    canon_set = [c for c, _ in c2e_pairs]
    ext_set = [e for _, e in c2e_pairs]
    if len(set(canon_set)) != len(canon_set) or len(set(ext_set)) != len(ext_set):
        raise ValueError(f"polymorphic route collision in industry '{industry}'")

    c2e_sorted = tuple(sorted(c2e_pairs, key=lambda kv: len(kv[0]), reverse=True))
    e2c_sorted = tuple(sorted(((e, c) for c, e in c2e_pairs), key=lambda kv: len(kv[0]), reverse=True))

    profile = PolymorphicProfile(
        enabled=True,
        seed=seed,
        industry=industry,
        canary_style=cfg.canary_style,
        brand_name=brand,
        company_domain=domain,
        session_cookie=cookie_name,
        server_header=server_header,
        api_prefix=api_prefix,
        error_style=error_style,
        reject_canonical_paths=cfg.reject_canonical_paths,
        field_aliasing=cfg.field_aliasing,
        anti_fingerprint=cfg.anti_fingerprint,
        canonical_to_external=c2e_sorted,
        external_to_canonical=e2c_sorted,
        field_aliases=tmpl.field_aliases if cfg.field_aliasing else (),
        stealth_prefixes=stealth_prefixes,
    )
    for canon, ext in c2e_sorted:
        roundtrip, matched = profile.to_canonical_path(ext)
        if not matched or roundtrip != canon:
            raise ValueError(f"non-bijective polymorphic mapping: {canon} <-> {ext}")
    return profile


class PolymorphicFacade:
    """Applies reversible request/response translation at the gateway boundary."""

    def __init__(self, profile: PolymorphicProfile) -> None:
        self.profile = profile
        self._path_re: re.Pattern[str] | None = None
        if profile.enabled:
            # Match canonical paths embedded inside text/HTML/JSON strings (longest first).
            roots = [re.escape(c) for c, _ in profile.canonical_to_external]
            roots.append(re.escape("/api/v1"))
            self._path_re = re.compile(
                r"(?<![A-Za-z0-9_.-])(" + "|".join(roots) + r")(?:/[A-Za-z0-9_./{}-]*)?"
            )

    def translate_request(self, info: RequestInfo) -> tuple[RequestInfo, bool]:
        """Return ``(canonical_request, is_canonical_probe)``."""
        if not self.profile.enabled:
            return info, False
        if self.profile.is_hidden_canonical_path(info.path):
            return info, True
        canon_path, matched = self.profile.to_canonical_path(info.path)
        if not matched or canon_path == info.path:
            return info, False
        return (
            RequestInfo(
                method=info.method,
                path=canon_path,
                query=info.query,
                headers=info.headers,
                client_ip=info.client_ip,
                body=info.body,
                cookies=info.cookies,
            ),
            False,
        )

    def rewrite_text_paths(self, text: str) -> str:
        if not self.profile.enabled or self._path_re is None or not text:
            return text
        return self._path_re.sub(lambda m: self.profile.to_external_path(m.group(0)), text)

    def _rewrite_json_value(self, value: Any, protected: set[str]) -> Any:
        if isinstance(value, str):
            if value in protected:
                return value
            return self.rewrite_text_paths(value)
        if isinstance(value, list):
            return [self._rewrite_json_value(item, protected) for item in value]
        if isinstance(value, dict):
            alias_map = dict(self.profile.field_aliases)
            out: dict[str, Any] = {}
            for k, v in value.items():
                new_key = alias_map.get(k, k)
                if k == "code" and isinstance(v, str) and v in alias_map:
                    out[new_key] = alias_map[v]
                else:
                    out[new_key] = self._rewrite_json_value(v, protected)
            return out
        return value

    def _reformat_error_envelope(
        self, obj: Any, status: int
    ) -> tuple[Any, str | None]:
        if (
            self.profile.error_style == "envelope"
            or status < 400
            or not isinstance(obj, dict)
            or not isinstance(obj.get("error"), dict)
        ):
            return obj, None
        err = obj["error"]
        code = str(err.get("code") or "error")
        msg = str(err.get("message") or "Request failed")
        req_id = str(err.get("request_id") or "")
        extra = {k: v for k, v in err.items() if k not in {"code", "message", "request_id"}}
        if self.profile.error_style == "rfc7807":
            shaped: dict[str, Any] = {
                "type": f"urn:{self.profile.industry}:error:{code}",
                "title": code.replace("_", " ").title(),
                "status": status,
                "detail": msg,
                "instance": req_id,
                **extra,
            }
            return shaped, "application/problem+json"
        if self.profile.error_style == "flat":
            shaped = {
                "ok": False,
                "err_code": code,
                "reason": msg,
                "trace_id": req_id,
                **extra,
            }
            return shaped, "application/json"
        return obj, None

    def translate_response(
        self, resp: ShellResponse, *, protected_tokens: set[str] | None = None
    ) -> ShellResponse:
        if not self.profile.enabled:
            return resp
        protected = protected_tokens or set()
        new_headers = dict(resp.headers)
        for hdr in ("Location", "location", "Link", "link"):
            if hdr in new_headers:
                new_headers[hdr] = self.rewrite_text_paths(new_headers[hdr])

        ctype = resp.content_type
        body = resp.body
        if ctype.startswith("application/json") and body:
            try:
                parsed = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                return ShellResponse(
                    resp.status, body, ctype, new_headers, resp.tier, resp.chain_stage, resp.cacheable
                )
            rewritten = self._rewrite_json_value(parsed, protected)
            rewritten, override_ctype = self._reformat_error_envelope(rewritten, resp.status)
            if override_ctype:
                ctype = override_ctype
            body = json.dumps(rewritten, separators=(",", ":")).encode("utf-8")
        elif ctype.startswith(("text/html", "text/plain")) and body:
            try:
                text = body.decode("utf-8")
                body = self.rewrite_text_paths(text).encode("utf-8")
            except UnicodeDecodeError:
                pass

        return ShellResponse(
            resp.status, body, ctype, new_headers, resp.tier, resp.chain_stage, resp.cacheable
        )
