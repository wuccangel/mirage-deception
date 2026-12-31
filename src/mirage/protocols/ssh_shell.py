"""Pure in-memory read-only virtual SSH shell backed by WorldView.vfs (Phase 11-A).

Zero subprocesses, zero host filesystem access, zero command evaluation.
"""

from __future__ import annotations

import posixpath
import shlex
from dataclasses import dataclass

from mirage.protocols.base import Operation
from mirage.world.vfs import (
    NodeType,
    VfsError,
    VfsIsDirectory,
    VfsNotDirectory,
    VfsNotFound,
    normalize_path,
)
from mirage.world.view import WorldView

_WRITE_CMDS: frozenset[str] = frozenset(
    {
        "rm", "mv", "cp", "touch", "mkdir", "rmdir", "chmod", "chown", "ln", "dd",
        "tee", "vi", "vim", "nano", "sed", "awk", "truncate", "echo",
    }
)
_ADMIN_OR_EXEC_CMDS: frozenset[str] = frozenset(
    {
        "sudo", "su", "passwd", "useradd", "usermod", "visudo", "mount", "umount",
        "systemctl", "service", "iptables", "sh", "bash", "zsh", "dash", "ksh",
        "python", "python3", "perl", "ruby", "php", "node", "curl", "wget", "nc",
        "ncat", "socat", "ssh", "scp", "sftp", "telnet", "ftp",
    }
)
_SHELL_META = (";", "|", "&&", "||", ">", "<", "`", "$(", "\n", "\r")


@dataclass(frozen=True, slots=True)
class ShellExecResult:
    output: str
    operation: Operation
    ceiling_hit: bool = False
    close: bool = False


class VirtualSshShell:
    """Session-scoped read-only restricted shell projecting WorldView."""

    def __init__(self, world: WorldView, username: str) -> None:
        self.world = world
        self.username = username
        self.cwd = world.vfs.root if world.vfs.exists(world.vfs.root) else "/"
        self.hostname = f"ops-bastion-01.{world.base.domain}"

    def _resolve(self, target: str) -> str:
        if not target or target == "~":
            return self.world.vfs.root
        if target.startswith("/"):
            return normalize_path(target)
        return normalize_path(posixpath.join(self.cwd, target))

    async def execute(self, raw_line: str) -> ShellExecResult:
        line = raw_line.strip()
        if not line:
            return ShellExecResult("", Operation.INFO)

        if any(meta in line for meta in _SHELL_META):
            return ShellExecResult(
                "rbash: restricted shell: command chaining, pipelines and redirection are disabled; "
                "privileged maintenance requires FIDO2 bastion approval.\n",
                Operation.ADMIN,
                ceiling_hit=True,
            )

        try:
            tokens = shlex.split(line)
        except ValueError:
            return ShellExecResult("rbash: syntax error: unmatched quote\n", Operation.OTHER)
        if not tokens:
            return ShellExecResult("", Operation.INFO)

        cmd = tokens[0]
        args = tokens[1:]

        if cmd in ("exit", "logout", "quit"):
            return ShellExecResult("logout\n", Operation.INFO, close=True)

        if cmd in _WRITE_CMDS:
            return ShellExecResult(
                f"rbash: {cmd}: read-only filesystem (immutable ops container)\n",
                Operation.WRITE,
                ceiling_hit=True,
            )

        if cmd in _ADMIN_OR_EXEC_CMDS:
            return ShellExecResult(
                f"rbash: {cmd}: operation denied in read-only bastion; "
                "elevated execution requires hardware FIDO2 change-control session.\n",
                Operation.ADMIN,
                ceiling_hit=True,
            )

        if cmd == "help":
            return ShellExecResult(
                "Allowed read-only commands: pwd, cd, ls, cat, head, tail, find, "
                "id, whoami, hostname, uname, env, ps, ss, exit\n",
                Operation.INFO,
            )
        if cmd == "pwd":
            return ShellExecResult(f"{self.cwd}\n", Operation.INFO)
        if cmd == "whoami":
            return ShellExecResult(f"{self.username}\n", Operation.INFO)
        if cmd == "hostname":
            return ShellExecResult(f"{self.hostname}\n", Operation.INFO)
        if cmd == "id":
            return ShellExecResult(
                f"uid=1000({self.username}) gid=1010(ops-readonly) "
                f"groups=1000({self.username}),1010(ops-readonly)\n",
                Operation.INFO,
            )
        if cmd == "uname":
            if "-a" in args:
                return ShellExecResult(
                    f"Linux {self.hostname} 6.6.32-lts #1 SMP x86_64 GNU/Linux\n",
                    Operation.INFO,
                )
            return ShellExecResult("Linux\n", Operation.INFO)

        if cmd == "cd":
            target = self._resolve(args[0] if args else "~")
            try:
                node = self.world.vfs.stat(target)
            except VfsNotFound:
                return ShellExecResult(
                    f"rbash: cd: {target}: No such file or directory\n", Operation.READ
                )
            if node.type is not NodeType.DIR:
                return ShellExecResult(f"rbash: cd: {target}: Not a directory\n", Operation.READ)
            self.cwd = node.path
            return ShellExecResult("", Operation.READ)

        if cmd == "ls":
            long_fmt = any(a.startswith("-") and "l" in a for a in args)
            paths = [a for a in args if not a.startswith("-")]
            target = self._resolve(paths[0] if paths else self.cwd)
            try:
                node = self.world.vfs.stat(target)
                if node.type is NodeType.FILE:
                    entries = [posixpath.basename(node.path)]
                    base_dir = posixpath.dirname(node.path)
                else:
                    entries = self.world.vfs.listdir(target)
                    base_dir = node.path
            except (VfsNotFound, VfsNotDirectory, VfsError):
                return ShellExecResult(
                    f"ls: cannot access '{target}': No such file or directory\n", Operation.READ
                )
            if not long_fmt:
                return ShellExecResult(
                    ("  ".join(entries) + "\n") if entries else "", Operation.READ
                )
            lines = []
            for name in entries:
                child = self.world.vfs.stat(posixpath.join(base_dir, name))
                prefix = "d" if child.type is NodeType.DIR else "-"
                perm = "rwxr-xr-x" if child.type is NodeType.DIR else "rw-r--r--"
                lines.append(
                    f"{prefix}{perm} 1 {child.owner} ops-readonly {child.size:>6} {child.mtime[:10]} {name}"
                )
            return ShellExecResult(("\n".join(lines) + "\n") if lines else "", Operation.READ)

        if cmd in ("cat", "head", "tail"):
            n_lines = 10
            files: list[str] = []
            idx = 0
            while idx < len(args):
                tok = args[idx]
                if tok == "-n" and idx + 1 < len(args) and args[idx + 1].isdigit():
                    n_lines = max(1, min(100, int(args[idx + 1])))
                    idx += 2
                elif tok.startswith("-n") and tok[2:].isdigit():
                    n_lines = max(1, min(100, int(tok[2:])))
                    idx += 1
                elif not tok.startswith("-"):
                    files.append(tok)
                    idx += 1
                else:
                    idx += 1
            if not files:
                return ShellExecResult(f"{cmd}: missing file operand\n", Operation.READ)
            target = self._resolve(files[0])
            try:
                content = await self.world.read_file(target)
            except VfsIsDirectory:
                return ShellExecResult(f"{cmd}: {target}: Is a directory\n", Operation.READ)
            except (VfsNotFound, VfsError):
                return ShellExecResult(
                    f"{cmd}: {target}: No such file or directory\n", Operation.READ
                )
            content_lines = content.splitlines()
            if cmd == "head":
                out = "\n".join(content_lines[:n_lines]) + ("\n" if content_lines else "")
            elif cmd == "tail":
                out = "\n".join(content_lines[-n_lines:]) + ("\n" if content_lines else "")
            else:
                out = content[:4096]
                if out and not out.endswith("\n"):
                    out += "\n"
            return ShellExecResult(out, Operation.READ)

        if cmd == "find":
            root = self._resolve(args[0] if args and not args[0].startswith("-") else self.cwd)
            if not self.world.vfs.exists(root):
                return ShellExecResult(
                    f"find: '{root}': No such file or directory\n", Operation.READ
                )
            prefix = root.rstrip("/") + "/"
            matched = [
                p for p in self.world.vfs.all_paths() if p == root or p.startswith(prefix)
            ][:100]
            return ShellExecResult("\n".join(matched) + "\n", Operation.READ)

        if cmd == "env":
            diag_tok = await self.world.issue_canary("diag_env_canary", "protocol:ssh:env")
            domain = self.world.base.domain
            lines = [
                f"USER={self.username}",
                f"HOME={self.world.vfs.root}",
                f"PWD={self.cwd}",
                "SHELL=/bin/rbash",
                f"SERVICE_DOMAIN={domain}",
                f"APP_CONFIG_PATH={self.world.vfs.root}/config/app.yaml",
                f"DIAG_ENV_TOKEN={diag_tok}",
            ]
            return ShellExecResult("\n".join(lines) + "\n", Operation.READ)

        if cmd == "ps":
            lines = [
                "  PID TTY          TIME CMD",
                "    1 ?        00:02:14 init",
                "  112 ?        00:14:09 app-gateway --readonly-bastion",
                "  204 ?        00:01:42 metrics-agent",
                "  841 pts/0    00:00:00 rbash",
            ]
            return ShellExecResult("\n".join(lines) + "\n", Operation.INFO)

        if cmd in ("ss", "netstat"):
            lines = ["Netid State  Local Address:Port   Peer Address:Port"]
            for svc in self.world.base.scenario.world.services:
                if svc.host != "169.254.169.254":
                    lines.append(f"tcp   ESTAB  127.0.0.1:48210      {svc.host}:{svc.port}")
            return ShellExecResult("\n".join(lines) + "\n", Operation.READ)

        return ShellExecResult(f"rbash: {cmd}: command not found\n", Operation.OTHER)
