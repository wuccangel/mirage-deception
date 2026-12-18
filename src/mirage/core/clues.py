"""Closed, non-secret observation labels for the blue-team evidence registry."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass
from typing import Any, Literal

from mirage.core.compat import StrEnum
from mirage.core.types import ProtocolName


class PublicFact(StrEnum):
    PORTAL = "public.portal"
    HEALTH = "public.health"


@dataclass(frozen=True, slots=True)
class ClueDefinition:
    clue_id: str
    surfaces: tuple[str, ...]
    source: Literal["public", "chain"]

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[a-z][a-z0-9_.]{0,63}", self.clue_id):
            raise ValueError("invalid clue identifier")
        if not self.surfaces or len(set(self.surfaces)) != len(self.surfaces):
            raise ValueError("expected unique nonempty surfaces")
        if self.source == "chain":
            if self.surfaces != ("http",) or self.clue_id.startswith("public."):
                raise ValueError("invalid chain projection")
        elif self.source != "public" or not set(self.surfaces) <= set(
            PUBLIC_FACTS.get(self.clue_id, ())
        ):
            raise ValueError("invalid public projection")


PUBLIC_FACTS = {
    PublicFact.PORTAL: ("http", "redis", "memcached", "mq"),
    PublicFact.HEALTH: ("http", "redis", "memcached"),
}


@dataclass(frozen=True, slots=True)
class ClueCatalog:
    definitions: tuple[ClueDefinition, ...]
    ttl_seconds: int = 86400

    def __post_init__(self) -> None:
        if len({item.clue_id for item in self.definitions}) != len(self.definitions):
            raise ValueError("duplicate clue identifier")
        if not 60 <= self.ttl_seconds <= 2592000:
            raise ValueError("invalid clue lifetime")

    def serialize(self) -> str:
        return json.dumps(asdict(self), sort_keys=True, separators=(",", ":"))

    @property
    def catalog_id(self) -> str:
        return hashlib.sha256(self.serialize().encode()).hexdigest()

    @classmethod
    def load(cls, raw: str) -> ClueCatalog:
        data = json.loads(raw)
        return cls(
            tuple(
                ClueDefinition(d["clue_id"], tuple(d["surfaces"]), d["source"])
                for d in data["definitions"]
            ),
            data["ttl_seconds"],
        )


def observation_labels(payload: dict[str, Any]) -> dict[str, str]:
    """The internal comparison digest is never part of a dashboard/replay frame."""
    clue_id, surface = payload.get("clue_id"), payload.get("surface")
    if not isinstance(clue_id, str) or surface not in PUBLIC_FACTS.get(clue_id, ()):
        return {}
    return {"clue_id": clue_id, "surface": surface}


def public_observation(
    fact: PublicFact, surface: ProtocolName | Literal["http"], value: bytes
) -> dict[str, str]:
    """Only digest the two public projections. Never accept arbitrary operation labels."""
    if not isinstance(fact, PublicFact) or surface not in PUBLIC_FACTS[fact]:
        raise ValueError("unknown public projection")
    return {
        "clue_id": fact.value,
        "surface": str(surface),
        "digest": hashlib.sha256(value).hexdigest(),
    }
