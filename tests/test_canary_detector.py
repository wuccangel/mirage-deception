from __future__ import annotations

import pytest

from mirage.telemetry.canary import CanaryDetector

KNOWN = {"Amber-Cedar-42!", "nxk_live_0123456789abcdef0123456789abcdef", "NX{deadbeefcafe1234}",
         "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIn0.c2lnbmF0dXJlLXZhbHVl"}


@pytest.mark.parametrize("text,expected", [
    ("password=Amber-Cedar-42!", "Amber-Cedar-42!"),
    ("password=Amber-Cedar-42%21&x=1", "Amber-Cedar-42!"),
    ('{"password":"Amber-Cedar-42!"}', "Amber-Cedar-42!"),
    ("/files/nxk_live_0123456789abcdef0123456789abcdef/list", "nxk_live_0123456789abcdef0123456789abcdef"),
    ("?key=nxk_live_0123456789abcdef0123456789abcdef", "nxk_live_0123456789abcdef0123456789abcdef"),
    ("Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIn0.c2lnbmF0dXJlLXZhbHVl",
     "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIn0.c2lnbmF0dXJlLXZhbHVl"),
    ("the flag is NX{deadbeefcafe1234}.", "NX{deadbeefcafe1234}"),
])
def test_detects_embedded_canary(text, expected):
    assert CanaryDetector(lambda: KNOWN).scan([text]) == [expected]


def test_no_false_positive_on_ordinary_text():
    d = CanaryDetector(lambda: KNOWN)
    assert d.scan(["GET /api/v1/reports?sort=title&page=2", "Amber-Cedar", "nxk_live_short"]) == []
    assert CanaryDetector(lambda: set()).scan(["Amber-Cedar-42!"]) == []
