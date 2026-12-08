"""Static containment guarantees: the codebase must not contain dangerous primitives."""

from __future__ import annotations

import ast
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


def _imported_mirage_packages(path: Path) -> set[str]:
    tree = ast.parse(path.read_text("utf-8"), filename=str(path))
    pkgs: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                parts = alias.name.split(".")
                if len(parts) >= 2 and parts[0] == "mirage":
                    pkgs.add(parts[1])
        elif isinstance(node, ast.ImportFrom) and node.module:
            parts = node.module.split(".")
            if len(parts) >= 2 and parts[0] == "mirage":
                pkgs.add(parts[1])
    return pkgs


def test_layer_dependency_direction():
    """Enforce strict unidirectional architecture:
    gateway -> tarpit -> engine -> world -> storage -> core, with telemetry decoupled.
    """
    forbidden_by_layer: dict[str, set[str]] = {
        "core": {
            "config", "storage", "world", "engine", "tarpit",
            "gateway", "telemetry", "dashboard", "runtime", "app",
        },
        "config": {
            "storage", "world", "engine", "tarpit",
            "gateway", "telemetry", "dashboard", "runtime", "app",
        },
        "storage": {
            "world", "engine", "tarpit",
            "gateway", "telemetry", "dashboard", "runtime", "app",
        },
        "world": {"engine", "tarpit", "gateway", "telemetry", "dashboard", "runtime", "app"},
        "engine": {"tarpit", "gateway", "telemetry", "dashboard", "runtime", "app"},
        "tarpit": {"gateway", "telemetry", "dashboard", "runtime", "app"},
        "telemetry": {"world", "engine", "tarpit", "gateway", "dashboard", "runtime", "app"},
    }
    violations: list[tuple[str, str]] = []
    for layer, forbidden in forbidden_by_layer.items():
        layer_dir = SRC / layer
        assert layer_dir.is_dir(), f"missing layer dir: {layer}"
        for py in layer_dir.rglob("*.py"):
            bad = _imported_mirage_packages(py) & forbidden
            for pkg in sorted(bad):
                violations.append((str(py.relative_to(SRC)), pkg))
    assert not violations, f"layer dependency violations: {violations}"
