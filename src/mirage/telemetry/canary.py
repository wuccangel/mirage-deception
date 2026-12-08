"""Canary replay detection: scans request material for previously issued tokens."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from urllib.parse import unquote_plus

# '=', '/', '+', '@', '$' are deliberately NOT token characters so that form/query/path
# encodings (key=value, /path/value, a+b) split cleanly around an embedded canary.
_TOKEN_RE = re.compile(r"[A-Za-z0-9_\-.!{}]{8,}")


class CanaryDetector:
    """Tokenizes request text and checks membership against known canaries.

    O(size of request) regardless of how many canaries have been issued.
    """

    def __init__(self, known: Callable[[], set[str]]) -> None:
        self._known = known

    def scan(self, texts: Iterable[str]) -> list[str]:
        known = self._known()
        if not known:
            return []
        found: dict[str, None] = {}
        for text in texts:
            if not text:
                continue
            for variant in (text, unquote_plus(text)):
                for tok in _TOKEN_RE.findall(variant):
                    if tok in known:
                        found[tok] = None
                    else:
                        # tolerate surrounding punctuation e.g. trailing '.' or '='
                        stripped = tok.strip(".")
                        if stripped != tok and stripped in known:
                            found[stripped] = None
        return list(found)
