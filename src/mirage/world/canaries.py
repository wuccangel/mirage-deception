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
    raise KeyError(f"unknown canary '{name}'")
