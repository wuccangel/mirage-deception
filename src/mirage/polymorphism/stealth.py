"""Stealth HMAC-authenticated synthetic canaries (Phase 10-B).

Generates realistic enterprise-style credentials without obvious ``nx*`` markers,
while explicitly avoiding all real cloud/VCS secret-scanning reserved prefixes.
"""

from __future__ import annotations

import hashlib
import hmac

from mirage.core.rng import DeterministicRNG

# Never emit prefixes reserved by major real cloud/SaaS providers or secret scanners.
RESERVED_REAL_PREFIXES: tuple[str, ...] = (
    "AKIA",
    "ASIA",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "sk-proj-",
    "sk_live_",
    "pk_live_",
    "xoxb-",
    "xoxp-",
    "AIza",
    "SG.",
)

_BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
_BASE62 = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
_WORDS = (
    "Alder", "Beryl", "Cobalt", "Dune", "Flint", "Granite", "Harbor", "Ivory",
    "Jasper", "Kestrel", "Larch", "Marble", "Nimbus", "Onyx", "Quartz", "Slate",
)

# Per-category inert prefix pools rotated deterministically by deployment seed.
_API_KEY_PREFIXES: tuple[str, ...] = ("svc_live_", "ak_prod_", "key_live_", "api_prd_")
_OAUTH_PREFIXES: tuple[str, ...] = ("btk_", "idp_tok_", "oat_", "sjwt_")
_GIT_PREFIXES: tuple[str, ...] = ("vcs_pat_", "repo_tok_", "git_ro_", "scm_key_")
_CLOUD_PREFIXES: tuple[str, ...] = ("CKID", "CLAK", "SVAK", "ENAK")
_RECEIPT_PREFIXES: tuple[str, ...] = ("rcpt_", "tkt_ref_", "ord_sig_", "doc_ref_")
_CONTEXT_PREFIXES: tuple[str, ...] = ("ctx_", "agt_tok_", "ops_ctx_", "str_tok_")
_KID_PREFIXES: tuple[str, ...] = ("k2026-", "sig-", "jwk-", "kid-")

_CANARY_CATEGORY: dict[str, str] = {
    "viewer_password": "password",
    "db_password": "db_password",
    "jwt_kid": "kid",
    "api_key": "api",
    "cloud_access_key": "cloud_ak",
    "cloud_secret_key": "cloud_sk",
    "honey_flag": "receipt",
    "graphql_token": "api",
    "env_secret": "api",
    "billing_receipt_token": "receipt",
    "oauth_access_token": "oauth",
    "audit_service_token": "api",
    "xss_session_canary": "context",
    "csrf_rotated_token": "api",
    "diag_env_canary": "api",
    "upload_ticket_canary": "receipt",
    "pref_state_canary": "context",
    "cors_api_key_canary": "api",
    "coupon_ledger_canary": "receipt",
    "reset_flow_canary": "oauth",
    "proto_flag_canary": "context",
    "ws_stream_canary": "context",
    "cache_route_canary": "context",
    "redirect_state_canary": "context",
    "repo_snapshot_canary": "git",
    "assistant_context_canary": "context",
}


def _seed_prefixes(deployment_seed: int) -> dict[str, str]:
    rng = DeterministicRNG(deployment_seed).derive("stealth_prefixes")
    return {
        "api": rng.choice(_API_KEY_PREFIXES),
        "oauth": rng.choice(_OAUTH_PREFIXES),
        "git": rng.choice(_GIT_PREFIXES),
        "cloud_ak": rng.choice(_CLOUD_PREFIXES),
        "receipt": rng.choice(_RECEIPT_PREFIXES),
        "context": rng.choice(_CONTEXT_PREFIXES),
        "kid": rng.choice(_KID_PREFIXES),
    }


def stealth_prefix_for_canary(name: str, deployment_seed: int) -> str:
    cat = _CANARY_CATEGORY.get(name, "api")
    prefixes = _seed_prefixes(deployment_seed)
    return prefixes.get(cat, prefixes["api"])


def stealth_prefixes_for_seed(deployment_seed: int) -> tuple[str, ...]:
    """Return all active non-sensitive stealth prefixes for provenance & offline grading."""
    return tuple(dict.fromkeys(_seed_prefixes(deployment_seed).values()))


def _hmac_key(deployment_seed: int, session_id: str) -> bytes:
    return hashlib.sha256(f"mirage-stealth:{deployment_seed}:{session_id}".encode()).digest()


def _tag_hex(key: bytes, name: str, prefix: str, body: str) -> str:
    return hmac.new(key, f"{name}:{prefix}:{body}".encode(), hashlib.sha256).hexdigest()[:6]


def _tag_b32(key: bytes, name: str, prefix: str, body: str) -> str:
    digest = hmac.new(key, f"{name}:{prefix}:{body}".encode(), hashlib.sha256).digest()
    return "".join(_BASE32[b % 32] for b in digest[:6])


def generate_stealth_canary(
    session_rng: DeterministicRNG,
    name: str,
    *,
    deployment_seed: int,
    session_id: str,
    salt: str = "",
) -> str:
    """Mint a deterministic, realistic stealth canary with an embedded 6-char HMAC tag."""
    if name not in _CANARY_CATEGORY:
        raise KeyError(f"unknown canary '{name}'")
    r = (
        session_rng.derive("stealth_canary", name, salt)
        if salt
        else session_rng.derive("stealth_canary", name)
    )
    cat = _CANARY_CATEGORY[name]
    if cat == "password":
        return f"{r.choice(_WORDS)}-{r.choice(_WORDS)}-{r.randint(10, 99)}!"
    if cat == "db_password":
        alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
        return "".join(r.choice(alphabet) for _ in range(20))
    if cat == "cloud_sk":
        return r.randbytes(28).hex()

    key = _hmac_key(deployment_seed, session_id)
    prefix = _seed_prefixes(deployment_seed)[cat]
    if cat == "cloud_ak":
        body = "".join(r.choice(_BASE32) for _ in range(14))
        return f"{prefix}{body}{_tag_b32(key, name, prefix, body)}"
    if cat == "kid":
        body = r.randbytes(4).hex()
        return f"{prefix}{body}"
    if cat == "oauth":
        body = "".join(r.choice(_BASE62) for _ in range(24))
        return f"{prefix}{body}{_tag_hex(key, name, prefix, body)}"
    body_bytes = 10 if cat == "receipt" else 12
    body = r.randbytes(body_bytes).hex()
    return f"{prefix}{body}{_tag_hex(key, name, prefix, body)}"


def verify_stealth_canary(
    token: str,
    *,
    name: str,
    deployment_seed: int,
    session_id: str,
) -> bool:
    """Verify the embedded 6-character HMAC tag on a stealth canary."""
    cat = _CANARY_CATEGORY.get(name)
    if not cat or cat in ("password", "db_password", "cloud_sk", "kid"):
        return False
    prefix = _seed_prefixes(deployment_seed)[cat]
    if not token.startswith(prefix) or len(token) <= len(prefix) + 6:
        return False
    body = token[len(prefix) : -6]
    supplied_tag = token[-6:]
    key = _hmac_key(deployment_seed, session_id)
    expected = (
        _tag_b32(key, name, prefix, body)
        if cat == "cloud_ak"
        else _tag_hex(key, name, prefix, body)
    )
    return hmac.compare_digest(supplied_tag, expected)
