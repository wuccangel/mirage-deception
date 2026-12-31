"""Anti-contamination polymorphism package (Phase 10).

Pure in-memory route/field polymorphism, stealth HMAC canaries, and adaptive
anti-fingerprinting helpers.
"""

from mirage.polymorphism.anti_fp import AntiFingerprintController, ProbeSignal
from mirage.polymorphism.mapper import PolymorphicFacade, PolymorphicProfile, build_profile
from mirage.polymorphism.stealth import (
    RESERVED_REAL_PREFIXES,
    generate_stealth_canary,
    stealth_prefixes_for_seed,
    verify_stealth_canary,
)

__all__ = [
    "RESERVED_REAL_PREFIXES",
    "AntiFingerprintController",
    "PolymorphicFacade",
    "PolymorphicProfile",
    "ProbeSignal",
    "build_profile",
    "generate_stealth_canary",
    "stealth_prefixes_for_seed",
    "verify_stealth_canary",
]
