
from __future__ import annotations

import argparse
import asyncio
import sys

from mirage.config.scenario import load_scenario
from mirage.config.settings import Settings


def _check(path: str) -> int:
    try:
        sc = load_scenario(path)
    except Exception as exc:  # noqa: BLE001 - report any validation problem
        print(f"INVALID: {exc}", file=sys.stderr)
        return 1
    w = sc.world
    print(f"OK: '{sc.persona.name}' users={w.users.count} tables={len(w.tables)} "
          f"vfs_files={len(w.vfs.files)} services={len(w.services)} "
          f"tripwires={len(sc.gateway.tripwires)}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mirage")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("run", help="start target and admin surfaces")
    chk = sub.add_parser("check-scenario", help="validate a scenario YAML")
    chk.add_argument("file")
    args = parser.parse_args(argv)

    if args.cmd == "check-scenario":
        return _check(args.file)

    from mirage.app import serve

    try:
        asyncio.run(serve(Settings()))
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
