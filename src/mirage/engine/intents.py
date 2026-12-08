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


def classify_intents(
    req: RequestInfo,
    canary_hits: list[str] | None = None,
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
    if _TRAVERSAL_RE.search(combined):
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

    if not scores:
        return [(Intent.NORMAL, 1.0)]

    return sorted(scores.items(), key=lambda item: (-item[1], item[0].value))
