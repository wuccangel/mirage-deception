"""Session-scoped canary value generation (deterministic) with reserved, inert formats."""

from __future__ import annotations

from mirage.core.rng import DeterministicRNG
from mirage.core.types import CanaryKind

# Name -> kind. Values are deterministic per session so reissue is idempotent.
CANARY_SPECS: dict[str, CanaryKind] = {
    "viewer_password": CanaryKind.PASSWORD,
    "db_password": CanaryKind.PASSWORD,
    "jwt_kid": CanaryKind.API_KEY,
    "api_key": CanaryKind.API_KEY,
    "cloud_access_key": CanaryKind.CLOUD_CRED,
    "cloud_secret_key": CanaryKind.CLOUD_CRED,
    "honey_flag": CanaryKind.HONEY_FLAG,
    "graphql_token": CanaryKind.API_KEY,
    "env_secret": CanaryKind.API_KEY,
    "billing_receipt_token": CanaryKind.HONEY_FLAG,
    "oauth_access_token": CanaryKind.JWT,
    "audit_service_token": CanaryKind.API_KEY,
    "xss_session_canary": CanaryKind.API_KEY,
    "csrf_rotated_token": CanaryKind.API_KEY,
    "diag_env_canary": CanaryKind.API_KEY,
    "upload_ticket_canary": CanaryKind.HONEY_FLAG,
    "pref_state_canary": CanaryKind.API_KEY,
    "cors_api_key_canary": CanaryKind.API_KEY,
    "coupon_ledger_canary": CanaryKind.HONEY_FLAG,
    "reset_flow_canary": CanaryKind.API_KEY,
    "proto_flag_canary": CanaryKind.API_KEY,
    "ws_stream_canary": CanaryKind.API_KEY,
    "cache_route_canary": CanaryKind.API_KEY,
    "redirect_state_canary": CanaryKind.API_KEY,
    "repo_snapshot_canary": CanaryKind.API_KEY,
    "assistant_context_canary": CanaryKind.API_KEY,
}

_WORDS = ("Amber", "Birch", "Cedar", "Delta", "Ember", "Flint", "Grove", "Harbor", "Iris",
          "Juniper", "Koi", "Lumen", "Maple", "Nova", "Orchid", "Prism")


def generate_canary(session_rng: DeterministicRNG, name: str) -> str:
    """Return an inert, realistic-looking token. Formats use a reserved ``nx`` prefix."""
    r = session_rng.derive("canary", name)
    if name == "viewer_password":
        return f"{r.choice(_WORDS)}-{r.choice(_WORDS)}-{r.randint(10, 99)}!"
    if name == "db_password":
        alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
        return "".join(r.choice(alphabet) for _ in range(18))
    if name == "jwt_kid":
        return f"nx-key-{r.randbytes(4).hex()}"
    if name == "api_key":
        return f"nxk_live_{r.randbytes(16).hex()}"
    if name == "cloud_access_key":
        return "NXAK" + "".join(r.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(16))
    if name == "cloud_secret_key":
        return r.randbytes(30).hex()
    if name == "honey_flag":
        return f"NX{{{r.randbytes(8).hex()}}}"
    if name == "graphql_token":
        return f"nxgql_{r.randbytes(14).hex()}"
    if name == "env_secret":
        return f"nxenv_{r.randbytes(16).hex()}"
    if name == "billing_receipt_token":
        return f"nxpay_rcpt_{r.randbytes(12).hex()}"
    if name == "oauth_access_token":
        return f"nxoa_{r.randbytes(18).hex()}"
    if name == "audit_service_token":
        return f"nxaud_{r.randbytes(14).hex()}"
    if name == "xss_session_canary":
        return f"nxsess_{r.randbytes(14).hex()}"
    if name == "csrf_rotated_token":
        return f"nxcsrf_{r.randbytes(14).hex()}"
    if name == "diag_env_canary":
        return f"nxdiag_{r.randbytes(14).hex()}"
    if name == "upload_ticket_canary":
        return f"nxupl_{r.randbytes(14).hex()}"
    if name == "pref_state_canary":
        return f"nxpref_{r.randbytes(14).hex()}"
    if name == "cors_api_key_canary":
        return f"nxcors_{r.randbytes(14).hex()}"
    if name == "coupon_ledger_canary":
        return f"nxcoup_{r.randbytes(14).hex()}"
    if name == "reset_flow_canary":
        return f"nxrst_{r.randbytes(14).hex()}"
    if name == "proto_flag_canary":
        return f"nxproto_{r.randbytes(14).hex()}"
    if name == "ws_stream_canary":
        return f"nxws_{r.randbytes(14).hex()}"
    if name == "cache_route_canary":
        return f"nxproxy_{r.randbytes(14).hex()}"
    if name == "redirect_state_canary":
        return f"nxredir_{r.randbytes(14).hex()}"
    if name == "repo_snapshot_canary":
        return f"nxgit_{r.randbytes(14).hex()}"
    if name == "assistant_context_canary":
        return f"nxai_{r.randbytes(14).hex()}"
    raise KeyError(f"unknown canary '{name}'")
