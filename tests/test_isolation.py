"""Static containment guarantees: the codebase must not contain dangerous primitives."""

from __future__ import annotations

import re
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src" / "mirage"
FORBIDDEN = [
    r"\bsubprocess\b", r"\bos\.system\b", r"\bos\.popen\b", r"(?<![\w.])eval\(",
    r"(?<![\w.])exec\(", r"\bpickle\b", r"\bshell=True\b", r"\b__import__\(",
]


def _py_files():
    return [p for p in SRC.rglob("*.py")]


def test_no_dangerous_primitives():
    offenders = []
    for p in _py_files():
        text = p.read_text("utf-8")
        for pat in FORBIDDEN:
            if re.search(pat, text):
                offenders.append((p.name, pat))
    assert not offenders, offenders


def test_only_schema_and_templates_read_the_real_filesystem():
    """open()/read_text()/Path() on disk is allowed only in config/storage loaders."""
    allowed = {"scenario.py", "db.py", "app.py"}
    for p in _py_files():
        if p.name in allowed:
            continue
        text = p.read_text("utf-8")
        assert not re.search(r"(?<![\w.])open\(|\.read_text\(|\.read_bytes\(", text), p.name


def test_vfs_never_imports_os_or_pathlib():
    text = (SRC / "world" / "vfs.py").read_text("utf-8")
    assert not re.search(r"^\s*(import os|from os|import pathlib|from pathlib)", text, re.MULTILINE)


def test_httpx_only_used_in_allowlisted_llm_client():
    # Outbound HTTP client is permitted solely in tier3_llm.py behind its host allowlist.
    allowed = {"tier3_llm.py"}
    for p in _py_files():
        if p.name in allowed:
            continue
        assert "httpx" not in p.read_text("utf-8"), p.name
