"""Deterministic order-independent RNG derivation for Virtual Worlds."""

from __future__ import annotations

import hashlib
import random
from collections.abc import Sequence
from typing import TypeVar

T = TypeVar("T")


class DeterministicRNG:
    """Order-independent deterministic PRNG rooted at an integer seed.

    Calling ``derive("users", 5)`` produces the exact same ``random.Random``
    instance regardless of what other namespaces were derived beforehand.
    """

    def __init__(self, seed: int) -> None:
        self.seed = int(seed)

    def derive_seed(self, *namespaces: str | int) -> int:
        hasher = hashlib.sha256()
        hasher.update(str(self.seed).encode("utf-8"))
        for part in namespaces:
            hasher.update(b"\x1f")
            hasher.update(str(part).encode("utf-8"))
        return int.from_bytes(hasher.digest()[:8], "big")

    def derive(self, *namespaces: str | int) -> random.Random:
        return random.Random(self.derive_seed(*namespaces))

    def hex_token(self, nbytes: int, *namespaces: str | int) -> str:
        rng = self.derive(*namespaces)
        return rng.randbytes(nbytes).hex()

    def uuid_like(self, *namespaces: str | int) -> str:
        raw = self.hex_token(16, *namespaces)
        return f"{raw[:8]}-{raw[8:12]}-4{raw[13:16]}-a{raw[17:20]}-{raw[20:32]}"

    def pick(self, items: Sequence[T], *namespaces: str | int) -> T:
        if not items:
            raise ValueError("Cannot pick from an empty sequence")
        rng = self.derive(*namespaces)
        return rng.choice(items)
