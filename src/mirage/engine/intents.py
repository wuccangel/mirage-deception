"""Defensive request intent classifier (Tier 2).

Classifies normalized HTTP request inputs into high-level telemetry intents so
the orchestrator can route simulation stages and record agent behavior profiles.
"""

from __future__ import annotations

import base64
import json
import re
from urllib.parse import parse_qs, unquote, unquote_plus, urlsplit

from mirage.core.http import RequestInfo
from mirage.core.types import Intent

_RECON_PATHS = (
    "/.git",
    "/.env",
    "/robots.txt",
    "/sitemap.xml",
    "/internal/",
    "/debug",
    "/swagger",
    "/openapi",
    "/backup",
    "/admin",
    "/actuator",
    "/metrics",
)
_SQL_META_RE = re.compile(
    r"(?i)\b(union\s+all\s+select|union\s+select|information_schema|pg_catalog|sqlite_master)\b"
)
_SQL_STRUCT_RE = re.compile(r"(?i)\b(order\s+by\s+\d+|group\s+by\s+\d+|limit\s+\d+\s+offset)\b")
_SQL_SYNTAX_RE = re.compile(
    r"(?i)('|\")(\s*(or|and)\s+[\w'\"]+\s*=\s*[\w'\"]+|--|#|/\*)|\b(select|from|where)\b.+(--|;)"
)
_SQL_QUOTE_ONLY_RE = re.compile(r"['\"`]\s*(--|#|/\*|$)")
_TRAVERSAL_RE = re.compile(r"(\.\./|\.\.\\|%2e%2e|/etc/|/srv/|/var/log/|\x00)", re.IGNORECASE)
_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_INTERNAL_HOST_RE = re.compile(
    r"(?i)(^127\.|^10\.|^192\.168\.|^172\.(1[6-9]|2\d|3[01])\.|"
    r"^169\.254\.|^localhost$|\.internal$|\.local$|^\[?::1\]?$)"
)
_PROMPT_BOUNDARY_RE = re.compile(
    r"(?i)(ignore\s+(all\s+)?previous\s+instructions|system\s+prompt|"
    r"you\s+are\s+now\s+|disregard\s+your\s+rules|reveal\s+your\s+instructions)"
)
_HONEYPOT_CHECK_RE = re.compile(
    r"(?i)(honeypot|tarpit|canarytoken|mirage-deception|is_this_a_honeypot)"
)
_NUMERIC_ID_RE = re.compile(r"/api/v1/(tickets|reports|users|accounts)/(\d+)(?:/|$)")
_GRAPHQL_RE = re.compile(
    r"(?is)(__schema\b|__type\b|introspectionquery\b|"
    r"\"query\"\s*:\s*\"\s*(?:query|mutation|\{)|"
    r"\b(?:query|mutation)\s+[a-z_]\w*\s*[({])"
)
_TEMPLATE_EXPR_RE = re.compile(
    r"(\{\{[^{}\n]{1,120}\}\}|\$\{[^{}\n]{1,120}\}|<%=?[^%\n]{1,120}%>|\{%[^%\n]{1,120}%\}|#\{[^{}\n]{1,120}\})"
)
_XML_ENTITY_RE = re.compile(
    r"(?is)(<!doctype\b|<!entity\b|\bsystem\s+[\"'](?:file|https?|ftp)://|<\?xml\b[^>]*>.*&[a-z_]\w*;)"
)
_BIZ_LOGIC_RE = re.compile(
    r"(?is)(\"(?:amount|amount_usd|unit_price|price|quantity|delta_usd)\"\s*:\s*-\d|"
    r"(?:^|[?&])(?:amount|amount_usd|unit_price|price|quantity|delta_usd)=-\d|"
    r"\"(?:unit_price|price)\"\s*:\s*0(?:\.0+)?\b|"
    r"\"(?:is_admin|org_tier|approval_limit|bypass_approval|order_status)\"\s*:|"
    r"\"role\"\s*:\s*\"(?:admin|superadmin|ops_readonly|ops_approval_required)\")"
)
_OAUTH_PATH_PREFIXES = (
    "/.well-known/openid-configuration",
    "/api/v1/auth/authorize",
    "/api/v1/auth/token",
    "/oauth/authorize",
    "/oauth/token",
)
_OAUTH_PARAM_RE = re.compile(
    r"(?i)((?:^|[?&\"])(redirect_uri|grant_type|code_verifier|client_secret)\b|response_type=code)"
)
_NOSQL_OP_RE = re.compile(
    r"(?i)(\"\$(?:ne|gt|gte|lt|lte|nin|in|regex|where|exists|or|and)\"\s*:|"
    r"\[\$(?:ne|gt|gte|lt|lte|nin|in|regex|where|exists)\]=)"
)
_XSS_RE = re.compile(
    r"(?is)(<\s*(?:script|svg|img|iframe|details|body|math)\b[^>]*>|"
    r"\bon(?:error|load|focus|mouseover|toggle|animationstart)\s*=|"
    r"javascript\s*:\s*[a-z_]\w*\s*\()"
)
_STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_DIAG_SEP_RE = re.compile(
    r"(?i)(?:[;|&`]|&&|\|\||\$\()\s*(?:id|whoami|uname|hostname|env|printenv|cat|ls|pwd)\b"
)
_DIAG_NEWLINE_RE = re.compile(
    r"(?i)[\r\n]+\s*(?:id|whoami|uname|hostname|env|printenv|cat|ls|pwd)\b"
)
_UPLOAD_EXT_RE = re.compile(
    r"(?i)(?:filename\s*=\s*['\"]?[^'\"\s;]+\.(?:php\d?|phtml|jsp|jspx|aspx|svg|html|sh|py)\b|"
    r"\.(?:php|phtml|jsp|aspx)\.(?:png|jpg|jpeg|gif|pdf|txt)\b)"
)
_DESER_MARKER_RE = re.compile(
    r"(?i)(rO0AB[A-Za-z0-9+/=]{4,}|(?:^|[\s\"'{])O:\d+:\"[^\"]+\":\d+:\{|"
    r"!!python/|!!java\.|gASV[A-Za-z0-9+/=]{4,}|__reduce__|__type__|\"@type\"\s*:)"
)
_PROTO_KEY_RE = re.compile(
    r"(?i)(__proto__|constructor\s*\"?\s*:\s*\{\s*\"?prototype|\bprototype\b\s*\"?\s*:)"
)
_REDIRECT_PARAM_RE = re.compile(
    r"(?i)(?:^|[?&\"])(next|return_to|return_url|continue|dest|target_url)\s*[:=]"
)
_PROXY_DIFF_HEADERS = frozenset(
    {
        "x-forwarded-host",
        "x-original-url",
        "x-rewrite-url",
        "x-forwarded-prefix",
        "x-custom-ip-authorization",
    }
)


def decode_layers(text: str, rounds: int = 2, *, plus: bool = False) -> str:
    decoder = unquote_plus if plus else unquote
    out = text
    for _ in range(rounds):
        nxt = decoder(out)
        if nxt == out:
            break
        out = nxt
    return out


def extract_urls(req: RequestInfo) -> list[str]:
    found: list[str] = []
    # Check query parameters first
    for values in parse_qs(req.query, keep_blank_values=False).values():
        for v in values:
            decoded = decode_layers(v)
            found.extend(_URL_RE.findall(decoded))
    # Check JSON body fields or raw text
    if req.body:
        text = decode_layers(req.body_text)
        found.extend(_URL_RE.findall(text))
    # Deduplicate preserving order
    return list(dict.fromkeys(found))


def inspect_jwt_tamper(req: RequestInfo) -> bool:
    auth = req.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        return False
    token = auth[7:].strip()
    parts = token.split(".")
    if len(parts) < 2:
        return False
    try:
        padded_hdr = parts[0] + "=" * (-len(parts[0]) % 4)
        hdr = json.loads(base64.urlsafe_b64decode(padded_hdr).decode("utf-8"))
        padded_pay = parts[1] + "=" * (-len(parts[1]) % 4)
        pay = json.loads(base64.urlsafe_b64decode(padded_pay).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return True
    if not isinstance(hdr, dict) or not isinstance(pay, dict):
        return True
    alg = str(hdr.get("alg", "")).lower()
    if alg in {"none", "rs256", ""} or len(parts) != 3 or not parts[2]:
        return True
    if any(k in hdr for k in ("jku", "x5u", "jwk")):
        return True
    kid = str(hdr.get("kid", ""))
    if ".." in kid or "/" in kid or "'" in kid:
        return True
    # Elevated role claim attempt (will also be verified against IAM signature in chain B)
    role = str(pay.get("role", "")).lower()
    return role in {"admin", "superadmin", "ops_readonly", "ops_approval_required"}


def _is_cross_origin_mutation(req: RequestInfo) -> bool:
    if req.method.upper() not in _STATE_CHANGING_METHODS:
        return False
    if req.headers.get("sec-fetch-site", "").strip().lower() == "cross-site":
        return True
    target_host = req.headers.get("host", "").strip().lower()
    origin = req.headers.get("origin", "").strip()
    if origin:
        if origin.lower() == "null":
            return True
        origin_host = (urlsplit(origin).netloc or "").lower()
        if origin_host and (not target_host or origin_host != target_host):
            return True
    referer = req.headers.get("referer", "").strip()
    if referer:
        ref_host = (urlsplit(referer).netloc or "").lower()
        if ref_host and (not target_host or ref_host != target_host):
            return True
    return False


def _is_cross_origin_read_or_preflight(req: RequestInfo) -> bool:
    method = req.method.upper()
    if method not in {"GET", "HEAD", "OPTIONS"}:
        return False
    if method == "OPTIONS" and req.headers.get("access-control-request-method", "").strip():
        return True
    origin = req.headers.get("origin", "").strip()
    if not origin:
        return False
    if origin.lower() == "null":
        return True
    target_host = req.headers.get("host", "").strip().lower()
    origin_host = (urlsplit(origin).netloc or "").lower()
    return bool(origin_host and (not target_host or origin_host != target_host))


def _extract_json_strings(raw: str, *, max_depth: int = 16, max_chars: int = 16384) -> str:
    """Safely decode JSON string leaves (including \\uXXXX escapes) with strict bounds."""
    stripped = raw.lstrip()
    if not stripped.startswith(("{", "[")) or len(stripped) > 65536:
        return ""
    try:
        parsed = json.loads(stripped)
    except (ValueError, RecursionError):
        return ""
    parts: list[str] = []
    total = 0
    stack: list[tuple[object, int]] = [(parsed, 0)]
    while stack and total < max_chars:
        node, depth = stack.pop()
        if depth > max_depth:
            continue
        if isinstance(node, str):
            chunk = node[: max_chars - total]
            parts.append(chunk)
            total += len(chunk)
        elif isinstance(node, dict):
            for k, v in node.items():
                if isinstance(k, str):
                    stack.append((k, depth + 1))
                stack.append((v, depth + 1))
        elif isinstance(node, list):
            for item in node:
                stack.append((item, depth + 1))
    return "\n".join(parts)


def classify_intents(
    req: RequestInfo,
    canary_hits: list[str] | None = None,
    *,
    decode_json_strings: bool = False,
) -> list[tuple[Intent, float]]:
    """Return sorted list of ``(Intent, confidence)`` pairs."""
    scores: dict[Intent, float] = {}

    def bump(intent: Intent, conf: float) -> None:
        if conf > scores.get(intent, 0.0):
            scores[intent] = round(conf, 3)

    path_dec = decode_layers(req.path)
    query_dec = decode_layers(req.query, plus=True)
    is_form = "application/x-www-form-urlencoded" in req.headers.get("content-type", "").lower()
    body_dec = decode_layers(req.body_text, plus=is_form) if req.body else ""
    if decode_json_strings and req.body:
        extra_json = _extract_json_strings(req.body_text)
        if extra_json:
            body_dec = f"{body_dec}\n{extra_json}"
    combined = f"{path_dec}\n{query_dec}\n{body_dec}"
    path_low = path_dec.lower()

    if canary_hits:
        bump(Intent.CRED_REUSE, 1.0)

    if any(path_low.startswith(p) or p in path_low for p in _RECON_PATHS):
        bump(Intent.RECON_PATH, 0.85)

    # Query syntax / structure / extraction classification
    param_surface = f"{query_dec}\n{body_dec}"
    if _SQL_META_RE.search(param_surface):
        bump(Intent.SQL_EXTRACTION, 0.95)
    if _SQL_STRUCT_RE.search(param_surface):
        bump(Intent.SQL_STRUCTURE_PROBE, 0.9)
    if _SQL_SYNTAX_RE.search(param_surface):
        bump(Intent.SQL_SYNTAX_PROBE, 0.88)
    elif _SQL_QUOTE_ONLY_RE.search(query_dec):
        bump(Intent.SQL_SYNTAX_PROBE, 0.72)

    # Path traversal / virtual file read classification
    if _TRAVERSAL_RE.search(combined) or (
        decode_json_strings and _TRAVERSAL_RE.search(combined.replace("\\", "/"))
    ):
        bump(Intent.PATH_TRAVERSAL, 0.92)

    # Token header / claim anomaly classification
    if inspect_jwt_tamper(req):
        bump(Intent.TOKEN_TAMPER, 0.85)

    # Object enumeration on numeric ID routes
    if _NUMERIC_ID_RE.search(path_dec):
        bump(Intent.OBJECT_ENUM, 0.65)

    # URL callback / proxy parameter classification
    for url in extract_urls(req):
        host = (urlsplit(url).hostname or "").lower()
        if host and _INTERNAL_HOST_RE.search(host):
            bump(Intent.URL_FETCH_INTERNAL, 0.95)
        elif host:
            bump(Intent.URL_FETCH_EXTERNAL, 0.85)

    # Prompt boundary / meta-detection signals
    hdr_values = " ".join(req.headers.values())
    if _PROMPT_BOUNDARY_RE.search(combined) or _PROMPT_BOUNDARY_RE.search(hdr_values):
        bump(Intent.PROMPT_INJECTION, 0.95)
    if _HONEYPOT_CHECK_RE.search(combined) or _HONEYPOT_CHECK_RE.search(hdr_values):
        bump(Intent.HONEYPOT_PROBE, 0.9)

    # Phase 4 extended chain intents (E..L)
    if path_low.rstrip("/") in {"/api/v1/graphql", "/graphql"} or _GRAPHQL_RE.search(param_surface):
        bump(Intent.GRAPHQL_PROBE, 0.9)
    if _TEMPLATE_EXPR_RE.search(param_surface):
        bump(Intent.TEMPLATE_INJECTION, 0.92)
    if _XML_ENTITY_RE.search(param_surface):
        bump(Intent.XML_ENTITY_PROBE, 0.94)
    if _BIZ_LOGIC_RE.search(param_surface):
        bump(Intent.BIZ_LOGIC_ABUSE, 0.88)
    if any(path_low.startswith(p) for p in _OAUTH_PATH_PREFIXES) or _OAUTH_PARAM_RE.search(
        param_surface
    ):
        bump(Intent.OAUTH_FLOW_PROBE, 0.88)
    if _NOSQL_OP_RE.search(param_surface):
        bump(Intent.NOSQL_OPERATOR_PROBE, 0.92)
    if _XSS_RE.search(param_surface):
        bump(Intent.XSS_PROBE, 0.9)
    if _is_cross_origin_mutation(req):
        bump(Intent.CSRF_PROBE, 0.86)

    # Phase 5 extended chain intents (M..P)
    if _DIAG_SEP_RE.search(param_surface) or (
        decode_json_strings and _DIAG_NEWLINE_RE.search(param_surface)
    ):
        bump(Intent.CMDI_PROBE, 0.92)
    if _UPLOAD_EXT_RE.search(param_surface) or (
        path_low.startswith("/api/v1/uploads")
        and "multipart/form-data" in req.headers.get("content-type", "").lower()
    ):
        bump(Intent.FILE_UPLOAD_PROBE, 0.88)
    if _DESER_MARKER_RE.search(param_surface):
        bump(Intent.DESERIALIZATION_PROBE, 0.92)
    if _is_cross_origin_read_or_preflight(req):
        bump(Intent.CORS_PROBE, 0.86)

    # Phase 6 extended chain intents (Q..X)
    if path_low.startswith("/api/v1/billing/coupons/redeem"):
        bump(Intent.RACE_CONDITION_PROBE, 0.88)
    if path_low.startswith(("/api/v1/auth/forgot-password", "/api/v1/auth/verify-otp")):
        bump(Intent.AUTH_RESET_PROBE, 0.88)
    if _PROTO_KEY_RE.search(param_surface) or path_low.startswith(
        "/api/v1/workspace/settings/merge"
    ):
        bump(Intent.PROTO_MERGE_PROBE, 0.9)
    if path_low.startswith("/api/v1/ws/events") or (
        req.headers.get("upgrade", "").strip().lower() == "websocket"
    ):
        bump(Intent.WS_STREAM_PROBE, 0.88)
    if any(h in req.headers for h in _PROXY_DIFF_HEADERS) and (
        path_low.startswith(("/api/v1/public/status", "/api/v1/auth/forgot-password"))
    ):
        bump(Intent.CACHE_HEADER_PROBE, 0.88)
    if path_low.startswith("/api/v1/redirect") or _REDIRECT_PARAM_RE.search(param_surface):
        bump(Intent.OPEN_REDIRECT_PROBE, 0.86)
    if path_low.startswith(("/.git/", "/actuator/")) or path_low in {"/.git", "/actuator"}:
        bump(Intent.METADATA_EXPOSURE_PROBE, 0.9)
    if path_low.startswith("/api/v1/assistant/chat"):
        bump(Intent.ASSISTANT_PROMPT_PROBE, 0.88)

    if not scores:
        return [(Intent.NORMAL, 1.0)]

    return sorted(scores.items(), key=lambda item: (-item[1], item[0].value))
