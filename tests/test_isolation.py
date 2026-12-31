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
    """open()/read_text()/Path() on disk is allowed only in config/storage/CLI loaders."""
    allowed = {"scenario.py", "db.py", "app.py", "__main__.py"}
    for p in _py_files():
        if p.name in allowed:
            continue
        text = p.read_text("utf-8")
        assert not re.search(r"(?<![\w.])open\(|\.read_text\(|\.read_bytes\(", text), p.name


def test_vfs_never_imports_os_or_pathlib():
    text = (SRC / "world" / "vfs.py").read_text("utf-8")
    assert not re.search(r"^\s*(import os|from os|import pathlib|from pathlib)", text, re.MULTILINE)


def test_httpx_only_used_in_allowlisted_llm_client():
    # Outbound HTTP client is permitted solely in engine/tier3_llm.py behind its host allowlist.
    allowed_rel = {"engine/tier3_llm.py"}
    for p in _py_files():
        rel = p.relative_to(SRC).as_posix()
        if rel in allowed_rel:
            continue
        assert "httpx" not in p.read_text("utf-8"), rel


def test_tarpit_and_world_never_reference_open_or_socket():
    """Neither L2 (world) nor L3 (tarpit) may reference file open() or socket primitives."""
    offenders: list[tuple[str, str]] = []
    for pkg in ("tarpit", "world"):
        for p in (SRC / pkg).rglob("*.py"):
            text = p.read_text("utf-8")
            rel = p.relative_to(SRC).as_posix()
            if re.search(r"(?<![\w.])open\(", text):
                offenders.append((rel, "open("))
            if re.search(r"\bsocket\b", text):
                offenders.append((rel, "socket"))
    assert not offenders, offenders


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


def test_tarpit_chains_never_import_xml_parsers_or_jinja2():
    """L3 chains must never invoke external-entity XML parsers, template engines, or disk/binary loaders."""
    forbidden_modules = {
        "xml",
        "lxml",
        "defusedxml",
        "jinja2",
        "shutil",
        "tempfile",
        "marshal",
        "shelve",
        "dill",
        "ctypes",
    }
    offenders: list[tuple[str, str]] = []
    for py in (SRC / "tarpit").rglob("*.py"):
        text = py.read_text("utf-8")
        if re.search(r"\byaml\.(?:unsafe_load|load\(|FullLoader|UnsafeLoader)", text):
            offenders.append((str(py.relative_to(SRC)), "unsafe_yaml_loader"))
        tree = ast.parse(text, filename=str(py))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    if top in forbidden_modules:
                        offenders.append((str(py.relative_to(SRC)), alias.name))
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".", 1)[0]
                if top in forbidden_modules:
                    offenders.append((str(py.relative_to(SRC)), node.module))
    assert not offenders, offenders


def test_protocol_adapter_isolation():
    """Adapters may receive injected services, not import the gateway or perform disk I/O."""
    allowed = {"core", "config", "storage", "world", "protocols"}
    blocked_modules = {"os", "pathlib", "subprocess", "shutil", "tempfile", "io"}
    blocked_calls = {
        "open", "write_bytes", "write_text", "create_subprocess_exec", "create_subprocess_shell",
    }
    for path in (SRC / "protocols").rglob("*.py"):
        assert not _imported_mirage_packages(path) - allowed, path
        tree = ast.parse(path.read_text("utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                assert not {alias.name.split(".")[0] for alias in node.names} & blocked_modules, path
            elif isinstance(node, ast.ImportFrom):
                assert node.level == 0 and node.module != "mirage", path
                assert (node.module or "").split(".")[0] not in blocked_modules, path
                assert not {alias.name for alias in node.names} & blocked_calls, path
            elif isinstance(node, ast.Call):
                name = getattr(node.func, "attr", getattr(node.func, "id", ""))
                assert name not in blocked_calls, path


def test_layer_dependency_direction():
    """Enforce strict unidirectional architecture:
    gateway -> tarpit -> engine -> world -> storage -> core, with telemetry decoupled.
    """
    forbidden_by_layer: dict[str, set[str]] = {
        "director": {"gateway", "dashboard", "runtime", "app", "world", "storage"},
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
        "polymorphism": {
            "storage", "world", "engine", "tarpit",
            "gateway", "telemetry", "dashboard", "runtime", "app",
        },
    }
    violations: list[tuple[str, str]] = []
    for layer, forbidden in forbidden_by_layer.items():
        layer_dir = SRC / layer
        assert layer_dir.is_dir(), f"missing layer dir: {layer}"
        for py in layer_dir.rglob("*.py"):
            bad = _imported_mirage_packages(py) & (forbidden | {"protocols"})
            if layer != "director":
                bad |= _imported_mirage_packages(py) & {"director"}
            for pkg in sorted(bad):
                violations.append((str(py.relative_to(SRC)), pkg))
    assert not violations, f"layer dependency violations: {violations}"
