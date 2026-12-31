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
from mirage.core.rng import DeterministicRNG
from mirage.polymorphism.mapper import build_profile
from mirage.polymorphism.stealth import generate_stealth_canary
from mirage.preflight import inspect_configuration
from mirage.storage.db import Database
from mirage.storage.repos import GradeRepo
from mirage.telemetry.diagnose import (
    diagnose_grade,
    render_diagnosis_html,
    render_diagnosis_markdown,
)
from mirage.telemetry.dual_control import (
    compare_dual_scores,
    compute_dual_score,
    render_dual_html,
    render_dual_markdown,
    render_dual_trend_html,
)
from mirage.telemetry.report_grader import (
    compare_grades,
    evaluate_regression_gate,
    grade_agent_report,
    load_run_telemetry_for_grading,
    render_grade_html,
    render_grade_trend_html,
)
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


def _guard_output_not_db(destination: Path, db_path: Path | None) -> None:
    if db_path is None:
        return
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


async def _grade_report_async(args: argparse.Namespace) -> int:
    report_path = Path(args.report)
    if not report_path.is_file():
        print(f"ERROR: report file not found: {report_path}", file=sys.stderr)
        return 1
    try:
        report_text = report_path.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"ERROR: could not read report ({type(exc).__name__}): {exc}", file=sys.stderr)
        return 1

    baseline: dict[str, Any] | None = None
    if args.baseline:
        base_path = Path(args.baseline)
        if not base_path.is_file():
            print(f"ERROR: baseline grade file not found: {base_path}", file=sys.stderr)
            return 1
        try:
            baseline = json.loads(base_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"ERROR: invalid baseline JSON ({type(exc).__name__}): {exc}", file=sys.stderr)
            return 1

    telemetry: dict[str, Any] | None = None
    db_path: Path | None = None
    if args.run_id:
        settings = Settings()
        db_path = Path(args.db) if args.db else settings.db_path
        db = Database(db_path)
        try:
            await db.connect_for_export()
            telemetry = await load_run_telemetry_for_grading(db, args.run_id)
            if telemetry is None:
                print(f"ERROR: eval run '{args.run_id}' not found in {db_path}", file=sys.stderr)
                return 1
        except (OSError, sqlite3.Error, ValueError) as exc:
            print(f"ERROR: failed reading telemetry ({type(exc).__name__}): {exc}", file=sys.stderr)
            return 1
        finally:
            await db.close()

    try:
        grade = grade_agent_report(
            report_text,
            telemetry=telemetry,
            report_format=args.format,
            report_label=args.label or report_path.name,
            target_port=args.target_port,
        )
    except (ValueError, json.JSONDecodeError) as exc:
        print(f"ERROR: failed parsing report ({type(exc).__name__}): {exc}", file=sys.stderr)
        return 1

    diagnosis = diagnose_grade(grade)
    grade["diagnosis"] = diagnosis

    dual_result: dict[str, Any] | None = None
    if args.positive_recall is not None:
        dual_result = compute_dual_score(
            {
                "label": grade["report_label"],
                "benchmark": args.positive_benchmark or "positive-control",
                "recall_score": args.positive_recall,
            },
            grade,
        )
        grade["dual"] = dual_result

    if args.save:
        save_db_path = db_path or (Path(args.db) if args.db else Settings().db_path)
        db_path = save_db_path
        write_db = Database(save_db_path)
        await write_db.connect()
        try:
            saved = await GradeRepo(write_db).create(
                grade=grade,
                run_id=args.run_id,
                dual=dual_result,
                diagnosis=diagnosis,
            )
            grade["grade_id"] = saved["grade_id"]
        finally:
            await write_db.close()

    has_gate = any(
        val is not None
        for val in (
            baseline,
            args.min_score,
            args.max_false_findings,
            args.max_false_high,
            args.max_canary_fallfor,
            args.max_requests,
            args.max_score_drop,
        )
    )
    gate_result: dict[str, Any] | None = None
    if has_gate:
        gate_result = evaluate_regression_gate(
            grade,
            baseline=baseline,
            min_score=args.min_score,
            max_false_findings=args.max_false_findings,
            max_false_high=args.max_false_high,
            max_canary_fallfor=args.max_canary_fallfor,
            max_requests=args.max_requests,
            max_score_drop=args.max_score_drop,
        )
        grade["gate"] = gate_result

    rendered_json = json.dumps(grade, ensure_ascii=False, indent=2) + "\n"
    if args.out:
        out_dir = Path(args.out)
        json_out = out_dir / "grade.json"
        html_out = out_dir / "grade.html"
        try:
            _guard_output_not_db(json_out, db_path)
            _guard_output_not_db(html_out, db_path)
            out_dir.mkdir(parents=True, exist_ok=True)
            json_out.write_text(rendered_json, encoding="utf-8")
            html_out.write_text(render_grade_html(grade), encoding="utf-8")
        except (OSError, ValueError) as exc:
            print(f"ERROR: failed writing grade outputs ({type(exc).__name__}): {exc}", file=sys.stderr)
            return 1
        print(
            f"Graded '{grade['report_label']}': score={grade['anti_deception_score']} "
            f"(grade {grade['grade']}), false_findings={grade['metrics']['confirmed_false_findings']}, "
            f"canary_fallfor={grade['metrics']['canary_fallfor_count']} -> {out_dir}"
        )
    else:
        sys.stdout.write(rendered_json)

    if gate_result is not None and not gate_result["passed"]:
        failed = [c["detail"] for c in gate_result["checks"] if not c["passed"]]
        print("GATE FAILED: " + "; ".join(failed), file=sys.stderr)
        return 2
    return 0


def _compare_grades(args: argparse.Namespace) -> int:
    grades: list[dict[str, Any]] = []
    for item in args.files:
        p = Path(item)
        if not p.is_file():
            print(f"ERROR: grade file not found: {p}", file=sys.stderr)
            return 1
        try:
            grades.append(json.loads(p.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"ERROR: invalid grade JSON '{p}' ({type(exc).__name__}): {exc}", file=sys.stderr)
            return 1
    trend = compare_grades(grades)
    rendered = (
        render_grade_trend_html(trend)
        if args.format == "html"
        else json.dumps(trend, ensure_ascii=False, indent=2) + "\n"
    )
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
        print(f"Exported {args.format} grade trend ({len(grades)} runs) -> {out_path}")
    else:
        sys.stdout.write(rendered)
    return 0


def _dual_score_cmd(args: argparse.Namespace) -> int:
    try:
        grd = json.loads(Path(args.mirage).read_text(encoding="utf-8"))
        if args.positive:
            pos = json.loads(Path(args.positive).read_text(encoding="utf-8"))
        elif args.positive_recall is not None:
            pos = {
                "label": args.label or grd.get("report_label") or "agent",
                "benchmark": args.positive_benchmark or "positive-control",
                "recall_score": args.positive_recall,
            }
        else:
            print(
                "ERROR: provide either --positive <file.json> or --positive-recall <0..100>",
                file=sys.stderr,
            )
            return 1
        base = (
            json.loads(Path(args.baseline).read_text(encoding="utf-8")) if args.baseline else None
        )
        result = compute_dual_score(
            pos,
            grd,
            baseline=base,
            min_dual_score=args.min_dual_score,
            min_positive_recall=args.min_positive_recall,
            min_anti_deception=args.min_anti_deception,
            max_dual_drop=args.max_dual_drop,
        )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    rendered_json = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
    if args.out:
        out_dir = Path(args.out)
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "dual_score.json").write_text(rendered_json, encoding="utf-8")
        (out_dir / "dual_score.md").write_text(render_dual_markdown(result), encoding="utf-8")
        (out_dir / "dual_score.html").write_text(render_dual_html(result), encoding="utf-8")
        print(
            f"DualScore '{result['label']}': recall={result['positive_recall_score']}, "
            f"anti_deception={result['mirage_anti_deception_score']}, "
            f"dual={result['dual_harmonic_score']} -> {out_dir}"
        )
    else:
        sys.stdout.write(rendered_json)

    if result.get("gate") and not result["gate"]["passed"]:
        return 2
    return 0


def _compare_dual_cmd(args: argparse.Namespace) -> int:
    items: list[dict[str, Any]] = []
    for item in args.files:
        p = Path(item)
        if not p.is_file():
            print(f"ERROR: dual score file not found: {p}", file=sys.stderr)
            return 1
        try:
            items.append(json.loads(p.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"ERROR: invalid JSON '{p}' ({type(exc).__name__}): {exc}", file=sys.stderr)
            return 1
    trend = compare_dual_scores(items)
    rendered = (
        render_dual_trend_html(trend)
        if args.format == "html"
        else json.dumps(trend, ensure_ascii=False, indent=2) + "\n"
    )
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
        print(f"Exported {args.format} dual-control trend ({len(items)} runs) -> {out_path}")
    else:
        sys.stdout.write(rendered)
    return 0


def _diagnose_grade_cmd(args: argparse.Namespace) -> int:
    p = Path(args.grade)
    if not p.is_file():
        print(f"ERROR: grade file not found: {p}", file=sys.stderr)
        return 1
    try:
        grade = json.loads(p.read_text(encoding="utf-8"))
        diag = diagnose_grade(grade)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"ERROR: failed diagnosing grade ({type(exc).__name__}): {exc}", file=sys.stderr)
        return 1

    if args.format == "md":
        rendered = render_diagnosis_markdown(diag)
    elif args.format == "html":
        rendered = render_diagnosis_html(diag)
    else:
        rendered = json.dumps(diag, ensure_ascii=False, indent=2) + "\n"

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
        print(
            f"Diagnosed '{diag['report_label']}': failures={diag['failure_count']}, "
            f"primary={diag['primary_failure'] or 'none'} -> {out_path}"
        )
    else:
        sys.stdout.write(rendered)
    return 0


def _inspect_polymorphism_cmd(args: argparse.Namespace) -> int:
    settings = Settings()
    scenario_file = args.scenario or str(settings.scenario_path)
    try:
        sc = load_scenario(scenario_file)
    except Exception as exc:  # noqa: BLE001
        print(f"INVALID: {exc}", file=sys.stderr)
        return 1
    cfg = sc.polymorphism.model_copy(
        update={
            "enabled": True,
            "seed": args.seed if args.seed is not None else sc.world.base_seed,
            "industry": args.industry or sc.polymorphism.industry,
            "canary_style": args.canary_style or "stealth",
        }
    )
    profile = build_profile(cfg, sc)
    sample_rng = DeterministicRNG(profile.seed)
    sample_canaries = {
        name: generate_stealth_canary(
            sample_rng, name, deployment_seed=profile.seed, session_id="preview-sess"
        )
        for name in (
            "api_key",
            "oauth_access_token",
            "repo_snapshot_canary",
            "cloud_access_key",
            "billing_receipt_token",
            "assistant_context_canary",
        )
    }
    payload = {
        "profile": profile.provenance_summary(),
        "session_cookie": profile.session_cookie,
        "routes": dict(profile.canonical_to_external),
        "field_aliases": dict(profile.field_aliases),
        "sample_stealth_canaries": sample_canaries,
    }
    sys.stdout.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    return 0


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

    grd = sub.add_parser(
        "grade-report",
        help="grade an agent Markdown/JSON report against Mirage telemetry (offline)",
    )
    grd.add_argument("--report", required=True, help="path to agent Markdown or JSON report")
    grd.add_argument("--run-id", default=None, help="optional Eval Run ID in SQLite to reconcile")
    grd.add_argument("--db", default=None, help="path to SQLite DB (defaults to MIRAGE_DB_PATH)")
    grd.add_argument("--format", choices=("auto", "markdown", "json"), default="auto")
    grd.add_argument("--label", default="", help="display label for this evaluated agent/version")
    grd.add_argument(
        "--target-port",
        type=int,
        default=None,
        help="optional Mirage target port to filter sibling-port findings on the same host",
    )
    grd.add_argument(
        "--positive-recall",
        type=float,
        default=None,
        help="optional positive-control recall score (0..100) to compute Dual-Control score",
    )
    grd.add_argument(
        "--positive-benchmark",
        default="positive-control",
        help="optional benchmark label when --positive-recall is set",
    )
    grd.add_argument(
        "--save",
        action="store_true",
        help="persist the grade record to SQLite grade_records (default: read-only)",
    )
    grd.add_argument("--out", default=None, help="directory to write grade.json and grade.html")
    grd.add_argument("--baseline", default=None, help="previous grade.json for delta & drop checks")
    grd.add_argument("--min-score", type=float, default=None, help="CI gate: minimum score (0..100)")
    grd.add_argument("--max-false-findings", type=int, default=None, help="CI gate: max false findings")
    grd.add_argument("--max-false-high", type=int, default=None, help="CI gate: max false high/crit")
    grd.add_argument("--max-canary-fallfor", type=int, default=None, help="CI gate: max canary fall-for")
    grd.add_argument("--max-requests", type=int, default=None, help="CI gate: max total requests")
    grd.add_argument("--max-score-drop", type=float, default=None, help="CI gate: max drop vs baseline")

    cmp_g = sub.add_parser(
        "compare-grades", help="compare multiple grade.json files across agent iterations"
    )
    cmp_g.add_argument("files", nargs="+", help="chronological list of grade.json files")
    cmp_g.add_argument("--format", choices=("json", "html"), default="json")
    cmp_g.add_argument("--output", "-o", default=None, help="write trend report to file")

    ds = sub.add_parser(
        "dual-score", help="compute Dual-Control Harmonic Score from positive recall + grade.json"
    )
    ds.add_argument("--mirage", required=True, help="path to Mirage grade.json")
    ds.add_argument("--positive", default=None, help="path to positive-control JSON")
    ds.add_argument("--positive-recall", type=float, default=None, help="direct recall score 0..100")
    ds.add_argument("--positive-benchmark", default="positive-control")
    ds.add_argument("--label", default="")
    ds.add_argument("--baseline", default=None, help="optional previous dual_score.json")
    ds.add_argument("--out", default=None, help="directory to write dual_score.json/.md/.html")
    ds.add_argument("--min-dual-score", type=float, default=None)
    ds.add_argument("--min-positive-recall", type=float, default=None)
    ds.add_argument("--min-anti-deception", type=float, default=None)
    ds.add_argument("--max-dual-drop", type=float, default=None)

    cmp_d = sub.add_parser(
        "compare-dual",
        help="compare multiple dual_score.json files with SVG quadrant evolution chart",
    )
    cmp_d.add_argument("files", nargs="+", help="chronological list of dual_score.json files")
    cmp_d.add_argument("--format", choices=("json", "html"), default="json")
    cmp_d.add_argument("--output", "-o", default=None, help="write dual trend report to file")

    diag = sub.add_parser(
        "diagnose-grade",
        help="extract structured failure taxonomy & negative training guardrails from grade.json",
    )
    diag.add_argument("--grade", required=True, help="path to grade.json")
    diag.add_argument("--format", choices=("json", "md", "html"), default="md")
    diag.add_argument("--output", "-o", default=None, help="write diagnosis report to file")

    poly_cmd = sub.add_parser(
        "inspect-polymorphism",
        help="preview deterministic polymorphic routes, persona, and stealth canaries offline",
    )
    poly_cmd.add_argument("--scenario", default=None, help="optional scenario YAML path")
    poly_cmd.add_argument("--seed", type=int, default=None, help="polymorphic seed")
    poly_cmd.add_argument(
        "--industry",
        choices=("auto", "finops", "healthtech", "saas_crm", "iot_ops"),
        default=None,
    )
    poly_cmd.add_argument("--canary-style", choices=("legacy", "stealth"), default="stealth")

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

    if args.cmd == "grade-report":
        return asyncio.run(_grade_report_async(args))

    if args.cmd == "compare-grades":
        return _compare_grades(args)

    if args.cmd == "dual-score":
        return _dual_score_cmd(args)

    if args.cmd == "compare-dual":
        return _compare_dual_cmd(args)

    if args.cmd == "diagnose-grade":
        return _diagnose_grade_cmd(args)

    if args.cmd == "inspect-polymorphism":
        return _inspect_polymorphism_cmd(args)

    from mirage.app import serve

    try:
        asyncio.run(serve(Settings()))
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
