"""Command-line entry point for the target-family audit pipeline."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .bundle import build_bundle
from .dedup import dedup_candidates
from .discovery import canonical_targets, discover_targets
from .models import DedupResult
from .pipeline import (
    append_checkpoint,
    load_candidates,
    load_probe,
    load_scan,
    load_verify,
    run_pipeline,
    run_target_pipeline,
    target_from_repo,
)
from .probe import prepare_probes
from .scanner import scan_repository
from .verify import verify_probes


def _write_json(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def _print(payload: object) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2))


def _add_common_date(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--date", default=time_date(), help="artifact date tag (YYYY-MM-DD)")


def time_date() -> str:
    import time

    return time.strftime("%Y-%m-%d", time.localtime())


def cmd_discover(args: argparse.Namespace) -> int:
    targets = discover_targets(args.workspace, args.date)
    _write_json(Path(args.output).resolve() / "discover.json", [item.to_dict() for item in targets])
    _print([item.to_dict() for item in targets])
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    result = scan_repository(args.repo)
    output = Path(args.output).resolve()
    _write_json(output / "scan.json", result.to_dict())
    _print(
        {
            "repository": result.root,
            "files_scanned": result.files_scanned,
            "candidates": len(result.candidates),
            "pattern_counts": result.pattern_counts,
            "errors": result.errors,
        }
    )
    return 0 if not result.errors else 1


def cmd_probe(args: argparse.Namespace) -> int:
    scan = load_scan(args.scan)
    target = target_from_repo(Path(args.repo).resolve().name, args.repo)
    bundle = prepare_probes(target, scan.candidates, Path(args.output).resolve())
    _write_json(Path(args.output).resolve() / "probe.json", bundle.to_dict())
    _print(bundle.to_dict())
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    scan = load_scan(args.scan)
    probe = load_probe(args.probe)
    result = verify_probes(probe, scan.candidates, args.repo, Path(args.output).resolve())
    _write_json(Path(args.output).resolve() / "verify.json", result.to_dict())
    _print(result.to_dict())
    return 0


def cmd_dedup(args: argparse.Namespace) -> int:
    candidates = load_candidates(args.scan)
    result = dedup_candidates(
        args.target,
        candidates,
        Path(args.output).resolve(),
        max_queries=args.max_queries,
    )
    _write_json(Path(args.output).resolve() / "dedup.json", result.to_dict())
    _print(result.to_dict())
    return 0


def cmd_bundle(args: argparse.Namespace) -> int:
    root = Path(args.dir).resolve()
    scan = load_scan(root / "scan.json")
    probe = load_probe(root / "probe.json")
    verify = load_verify(root / "verify.json")
    dedup_payload = json.loads((root / "dedup.json").read_text(encoding="utf-8"))
    for key in ("reproduced", "unverified", "static_confirmed"):
        dedup_payload.pop(key, None)
    dedup = DedupResult(**dedup_payload)
    target = target_from_repo(args.target, args.repo)
    index = build_bundle(
        target,
        scan,
        probe,
        verify,
        dedup,
        root,
        [root / "scan.json", root / "probe.json", root / "verify.json", root / "dedup.json"],
    )
    _print({"bundle": str(root / "bundle"), "submission_status": index["submission_status"]})
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    summary = run_pipeline(
        args.workspace,
        args.output,
        args.date,
        skip_dedup=args.skip_dedup,
        static_only=args.static_only,
    )
    _print(
        {
            "output": summary.output_root,
            "targets": len(summary.targets),
            "metrics": summary.metrics,
            "known_points": [
                {"target": item["target"], "points": item["known_points"]}
                for item in summary.targets
            ],
        }
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m vulnagent.target_audit",
        description="Local target-family audit: discover, scan, probe, verify, dedup, bundle.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    discover = sub.add_parser("discover", help="rank local candidate repositories")
    discover.add_argument("--workspace", default=".")
    discover.add_argument("--output", default="artifacts/audit_pipeline")
    _add_common_date(discover)
    discover.set_defaults(func=cmd_discover)

    scan = sub.add_parser("scan", help="run the four static recognisers")
    scan.add_argument("--repo", required=True)
    scan.add_argument("--output", required=True)
    scan.set_defaults(func=cmd_scan)

    probe = sub.add_parser("probe", help="prepare local triggers and commands")
    probe.add_argument("--repo", required=True)
    probe.add_argument("--scan", required=True)
    probe.add_argument("--output", required=True)
    probe.set_defaults(func=cmd_probe)

    verify = sub.add_parser("verify", help="run prepared probes three times plus a control")
    verify.add_argument("--repo", required=True)
    verify.add_argument("--scan", required=True)
    verify.add_argument("--probe", required=True)
    verify.add_argument("--output", required=True)
    verify.set_defaults(func=cmd_verify)

    dedup = sub.add_parser("dedup", help="query NVD and GitHub with cache/rate limit")
    dedup.add_argument("--target", required=True)
    dedup.add_argument("--scan", required=True)
    dedup.add_argument("--output", required=True)
    dedup.add_argument("--max-queries", type=int, default=2)
    dedup.set_defaults(func=cmd_dedup)

    bundle = sub.add_parser("bundle", help="create a local submission skeleton (never sent)")
    bundle.add_argument("--target", required=True)
    bundle.add_argument("--repo", required=True)
    bundle.add_argument("--dir", required=True)
    bundle.set_defaults(func=cmd_bundle)

    run = sub.add_parser("run", help="run the complete pipeline on the frozen targets")
    run.add_argument("--workspace", default=".")
    run.add_argument("--output", default="artifacts/audit_pipeline_2026-11-07")
    run.add_argument("--skip-dedup", action="store_true")
    run.add_argument("--static-only", action="store_true")
    _add_common_date(run)
    run.set_defaults(func=cmd_run)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "run":
        Path(args.output).mkdir(parents=True, exist_ok=True)
        append_checkpoint(
            Path(args.output),
            "cli_start",
            f"command=run workspace={args.workspace}",
            "discover/scan/probe/verify/dedup/bundle",
        )
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        return 130
    except Exception as exc:  # noqa: BLE001 - CLI reports a fail-closed error instead of a traceback
        print(f"target_audit error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
