from __future__ import annotations

import argparse
import asyncio
import json
import sqlite3
import sys
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from mirage.config.scenario import load_scenario
from mirage.config.settings import Settings
from mirage.preflight import inspect_configuration
from mirage.storage.db import Database
from mirage.telemetry.report_loader import load_run_report
from mirage.telemetry.reports import compare_run_reports, render_run_report_html


def _check(path: str) -> int:
    try:
        sc = load_scenario(path)
    except Exception as exc:  # noqa: BLE001 - report any validation problem
        print(f"INVALID: {exc}", file=sys.stderr)
        return 1
    w = sc.world
    print(
        f"OK: '{sc.persona.name}' users={w.users.count} tables={len(w.tables)} "
        f"vfs_files={len(w.vfs.files)} services={len(w.services)} "
        f"tripwires={len(sc.gateway.tripwires)}"
    )
    return 0


def _preflight(path: str | None, offline: bool) -> int:
    try:
        settings = Settings()
        scenario = load_scenario(path or settings.scenario_path)
        result = inspect_configuration(settings, scenario)
    except ValidationError as exc:
        fields = [".".join(map(str, e["loc"])) or "settings" for e in exc.errors()]
        print("INVALID: check configuration fields: " + ", ".join(fields), file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001 - never echo YAML, URLs or environment values
        print(f"INVALID: configuration could not be loaded ({type(exc).__name__})", file=sys.stderr)
        return 1
    if offline and result["model_calls_enabled"]:
        result["errors"].append("offline mode requires all model calls disabled")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return int(bool(result["errors"]))


async def _export_run_async(
    run_id: str,
    *,
    db_path: Path,
    fmt: str,
    compare_ids: list[str],
    output: str | None,
    enabled_chains: tuple[str, ...] | None = None,
) -> int:
    db = Database(db_path)
    try:
        if output:
            destination = Path(output)
            source = db_path.resolve()
            reserved = [
                source,
                *(Path(str(source) + suffix) for suffix in ("-wal", "-shm", "-journal")),
            ]
            if any(
                destination.resolve() == file
                or (destination.exists() and file.exists() and destination.samefile(file))
                for file in reserved
            ):
                raise ValueError("report output must not replace the database or its sidecars")
        await db.connect_for_export()
        primary = await load_run_report(db, run_id, enabled_chains)
        if primary is None:
            print(f"ERROR: eval run '{run_id}' not found in {db_path}", file=sys.stderr)
            return 1

        comparison: dict[str, Any] | None = None
        if compare_ids:
            others: list[dict[str, Any]] = []
            for oid in dict.fromkeys(compare_ids):
                if oid == run_id:
                    continue
                rep = await load_run_report(db, oid, enabled_chains)
                if rep is None:
                    print(f"ERROR: comparison run '{oid}' not found in {db_path}", file=sys.stderr)
                    return 1
                others.append(rep)
            if others:
                comparison = compare_run_reports([primary, *others])

        if fmt == "html":
            rendered = render_run_report_html(primary, comparison=comparison)
        else:
            payload = {**primary, "comparison": comparison} if comparison is not None else primary
            rendered = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"

        if output:
            out_path = Path(output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered, encoding="utf-8")
            print(f"Exported {fmt} report for '{run_id}' -> {out_path}")
        else:
            sys.stdout.write(rendered)
        return 0
    except (OSError, sqlite3.Error, ValueError) as exc:
        print(f"ERROR: report export failed ({type(exc).__name__}): {exc}", file=sys.stderr)
        return 1
    finally:
        await db.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mirage")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("run", help="start target and admin surfaces")

    chk = sub.add_parser("check-scenario", help="validate a scenario YAML")
    chk.add_argument("file")

    check_p7 = sub.add_parser(
        "check-p7", help="inspect merged configuration without starting services"
    )
    check_p7.add_argument(
        "file", nargs="?", help="scenario override (default: configured scenario)"
    )
    check_p7.add_argument("--offline", action="store_true", help="fail if model calls are enabled")

    exp = sub.add_parser("export-run", help="export an Eval Run report (JSON or HTML) from SQLite")
    exp.add_argument("run_id", help="Eval Run ID to export")
    exp.add_argument("--format", choices=("json", "html"), default="json")
    exp.add_argument("--compare", default="", help="comma-separated run IDs to compare against")
    exp.add_argument("--db", default=None, help="path to SQLite DB (defaults to MIRAGE_DB_PATH)")
    exp.add_argument("--output", "-o", default=None, help="write report to file instead of stdout")

    args = parser.parse_args(argv)

    if args.cmd == "check-scenario":
        return _check(args.file)

    if args.cmd == "check-p7":
        return _preflight(args.file, args.offline)

    if args.cmd == "export-run":
        settings = Settings()
        db_path = Path(args.db) if args.db else settings.db_path
        compare_ids = [item.strip() for item in args.compare.split(",") if item.strip()]
        enabled_chains: tuple[str, ...] | None = None
        if Path(settings.scenario_path).is_file():
            enabled_chains = load_scenario(settings.scenario_path).chains.enabled_ids()
        return asyncio.run(
            _export_run_async(
                args.run_id,
                db_path=db_path,
                fmt=args.format,
                compare_ids=compare_ids,
                output=args.output,
                enabled_chains=enabled_chains,
            )
        )

    from mirage.app import serve

    try:
        asyncio.run(serve(Settings()))
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
