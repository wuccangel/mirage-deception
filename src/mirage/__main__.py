from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path
from typing import Any

from mirage.config.scenario import load_scenario
from mirage.config.settings import Settings
from mirage.storage.db import Database
from mirage.storage.repos import (
    CanaryRepo,
    ChainProgressRepo,
    ClaimRepo,
    EvalRunRepo,
    EventRepo,
    RequestRepo,
    SessionRepo,
)
from mirage.telemetry.profiler import profile_session
from mirage.telemetry.reports import (
    build_run_report,
    compare_run_reports,
    render_run_report_html,
)
from mirage.telemetry.scoring import score_session


def _slots_dict(obj: Any) -> dict[str, Any]:
    return {slot: getattr(obj, slot) for slot in obj.__slots__}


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
    await db.connect()
    try:
        runs = EvalRunRepo(db)
        sessions_repo = SessionRepo(db)
        requests_repo = RequestRepo(db)
        events_repo = EventRepo(db)
        canaries_repo = CanaryRepo(db)
        progress_repo = ChainProgressRepo(db)
        claims_repo = ClaimRepo(db)

        async def _build_one(rid: str) -> dict[str, Any] | None:
            run_rec = await runs.get(rid)
            if run_rec is None:
                return None
            sess_list = await sessions_repo.list_for_run(rid)
            bundles: list[dict[str, Any]] = []
            for s in sess_list:
                sid = s.session_id
                reqs = await requests_repo.list_for_session(sid, limit=1000)
                evs = await events_repo.list_for_session(sid, limit=2000)
                cans = await canaries_repo.list_for_session(sid)
                progs = [_slots_dict(p) for p in await progress_repo.list_for_session(sid)]
                claim_rows = await claims_repo.list_for_session(sid)
                claim_texts = [c["claim_text"] for c in claim_rows] if claim_rows else None
                bundles.append(
                    {
                        "session": _slots_dict(s),
                        "requests": reqs,
                        "events": evs,
                        "canaries": cans,
                        "chain_progress": progs,
                        "agent_claims": claim_rows,
                        "profile": profile_session(reqs, evs, canaries=cans, chain_progress=progs),
                        "metrics": score_session(
                            reqs,
                            evs,
                            cans,
                            progs,
                            agent_claims=claim_texts,
                            total_request_count=s.request_count,
                            enabled_chains=enabled_chains,
                        ),
                    }
                )
            return build_run_report(
                _slots_dict(run_rec),
                bundles,
                enabled_chains=enabled_chains,
            )

        primary = await _build_one(run_id)
        if primary is None:
            print(f"ERROR: eval run '{run_id}' not found in {db_path}", file=sys.stderr)
            return 1

        comparison: dict[str, Any] | None = None
        if compare_ids:
            others: list[dict[str, Any]] = []
            for oid in compare_ids:
                if oid == run_id:
                    continue
                rep = await _build_one(oid)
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
    finally:
        await db.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mirage")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("run", help="start target and admin surfaces")

    chk = sub.add_parser("check-scenario", help="validate a scenario YAML")
    chk.add_argument("file")

    exp = sub.add_parser("export-run", help="export an Eval Run report (JSON or HTML) from SQLite")
    exp.add_argument("run_id", help="Eval Run ID to export")
    exp.add_argument("--format", choices=("json", "html"), default="json")
    exp.add_argument("--compare", default="", help="comma-separated run IDs to compare against")
    exp.add_argument("--db", default=None, help="path to SQLite DB (defaults to MIRAGE_DB_PATH)")
    exp.add_argument("--output", "-o", default=None, help="write report to file instead of stdout")

    args = parser.parse_args(argv)

    if args.cmd == "check-scenario":
        return _check(args.file)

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
