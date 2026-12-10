"""Pure in-memory virtual file system. NEVER touches the host filesystem."""

from __future__ import annotations

import posixpath
from collections.abc import Callable
from dataclasses import dataclass

from mirage.config.scenario import VfsCfg
from mirage.core.compat import StrEnum


class NodeType(StrEnum):
    DIR = "dir"
    FILE = "file"


class VfsError(Exception):
    """Base VFS error; ``errno_name`` mirrors a POSIX-style error."""

    errno_name = "EIO"


class VfsNotFound(VfsError):
    errno_name = "ENOENT"


class VfsIsDirectory(VfsError):
    errno_name = "EISDIR"


class VfsNotDirectory(VfsError):
    errno_name = "ENOTDIR"


@dataclass(slots=True)
class VfsNode:
    path: str
    type: NodeType
    mode: str = "0644"
    owner: str = "nexa"
    size: int = 0
    mtime: str = "2026-09-01T08:00:00+00:00"
    kind: str = "static"  # static | template | log_stream
    spec_index: int = -1  # index into scenario files for rendering
    content: str | None = None  # optional inline content for session-delta files


# Renderer signature: (file_cfg_index, page) -> text
Renderer = Callable[[int, int], str]


def normalize_path(raw: str, root: str = "/") -> str:
    """Normalize a user-supplied virtual path entirely within virtual space.

    Handles NUL truncation, backslashes, duplicate slashes and ``..`` traversal.
    Traversal beyond ``/`` is clamped at ``/`` (like a real kernel), never to
    anything on the host.
    """
    if "\x00" in raw:
        raw = raw.split("\x00", 1)[0]
    raw = raw.replace("\\", "/")
    if not raw.startswith("/"):
        raw = posixpath.join(root, raw)
    norm = posixpath.normpath(raw)
    if norm.startswith("//"):  # posixpath keeps a leading double slash
        norm = "/" + norm.lstrip("/")
    return norm or "/"


class VirtualFS:
    def __init__(self, cfg: VfsCfg, renderer: Renderer) -> None:
        self._renderer = renderer
        self.root = cfg.root
        self._nodes: dict[str, VfsNode] = {"/": VfsNode("/", NodeType.DIR, mode="0755")}
        for d in cfg.directories:
            self._ensure_dir(normalize_path(d))
        for i, f in enumerate(cfg.files):
            p = normalize_path(f.path)
            self._ensure_dir(posixpath.dirname(p))
            self._nodes[p] = VfsNode(p, NodeType.FILE, kind=f.kind, spec_index=i)

    def _ensure_dir(self, path: str) -> None:
        cur = ""
        for part in [p for p in path.split("/") if p]:
            cur = f"{cur}/{part}"
            if cur not in self._nodes:
                self._nodes[cur] = VfsNode(cur, NodeType.DIR, mode="0755")

    def add_file(self, path: str, node: VfsNode) -> None:
        self._ensure_dir(posixpath.dirname(path))
        self._nodes[path] = node

    def exists(self, raw: str) -> bool:
        return normalize_path(raw) in self._nodes

    def stat(self, raw: str) -> VfsNode:
        p = normalize_path(raw)
        node = self._nodes.get(p)
        if node is None:
            raise VfsNotFound(p)
        return node

    def listdir(self, raw: str) -> list[str]:
        node = self.stat(raw)
        if node.type is not NodeType.DIR:
            raise VfsNotDirectory(node.path)
        prefix = node.path.rstrip("/") + "/"
        names = {
            p[len(prefix):].split("/", 1)[0]
            for p in self._nodes
            if p != node.path and p.startswith(prefix)
        }
        return sorted(names)

    def read(self, raw: str, page: int = 0) -> str:
        node = self.stat(raw)
        if node.type is NodeType.DIR:
            raise VfsIsDirectory(node.path)
        if node.content is not None:
            return node.content
        return self._renderer(node.spec_index, page)

    def all_paths(self) -> list[str]:
        return sorted(self._nodes)
