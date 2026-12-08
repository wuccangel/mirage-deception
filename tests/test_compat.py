"""Python 3.10 compatibility guarantees for StrEnum / UTC semantics."""

from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path

from mirage.core.clock import ManualClock
from mirage.core.compat import UTC, StrEnum
from mirage.core.types import EventType, Intent, Role
from mirage.world.fsm import Trigger

SRC = Path(__file__).resolve().parents[1] / "src" / "mirage"


def test_strenum_behaves_like_its_value():
    assert str(Intent.NORMAL) == "NORMAL"
    assert f"{EventType.REQUEST_RECEIVED}" == "request.received"
    assert "{}".format(Trigger.IDLE) == "idle"  # noqa: UP032 - exercises str.format path
    assert f"{Role.VIEWER:>8}" == "  viewer"
    assert Intent.NORMAL == "NORMAL"
    assert isinstance(Intent.NORMAL, str)
    assert json.dumps({"t": EventType.TRIPWIRE_HIT}) == '{"t": "tripwire.hit"}'
    assert {Role.VIEWER: 1}["viewer"] == 1


def test_strenum_lookup_by_value():
    assert Role("viewer") is Role.VIEWER
    assert EventType("canary.reused") is EventType.CANARY_REUSED


def test_strenum_auto_value_is_lowercase_name():
    from enum import auto

    class Color(StrEnum):
        RED = auto()

    assert Color.RED.value == "red" and str(Color.RED) == "red"


def test_clock_iso_roundtrip_on_310():
    iso = ManualClock().iso_now()
    assert iso.endswith("+00:00")
    parsed = datetime.fromisoformat(iso)
    assert parsed.tzinfo is not None and parsed.utcoffset() == UTC.utcoffset(None)


def test_no_311_only_stdlib_usage():
    """New code must import StrEnum / UTC from mirage.core.compat."""
    forbidden = [
        r"^\s*from enum import .*\bStrEnum\b",
        r"^\s*from datetime import .*\bUTC\b",
        r"\bdatetime\.UTC\b",
        r"^\s*import tomllib\b",
        r"^\s*from typing import .*\bSelf\b",
        r"\basyncio\.TaskGroup\b",
        r"\basyncio\.timeout\(",
        r"\bExceptionGroup\b",
    ]
    offenders = []
    for p in SRC.rglob("*.py"):
        if p.name == "compat.py":
            continue
        text = p.read_text("utf-8")
        for pat in forbidden:
            if re.search(pat, text, re.MULTILINE):
                offenders.append((str(p.relative_to(SRC)), pat))
    assert not offenders, offenders
