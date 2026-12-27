"""Offline batch entry point for ``patch-protocol-eval/1``.

Reads a frozen JSON manifest of ``(target_spec, patch_diff)`` entries and
evaluates each one with the production three-protocol verifier.  No remote
model calls, no image pulls and no network access are performed.  A single
failing target/patch is recorded as an ``error`` record and never aborts the
batch.

Example::

    python experiments/eval_patch_protocols.py \\
        --manifest artifacts/patch_protocol/manifest.json \\
        --out-dir artifacts/patch_protocol/run_2026-12-25 \\
        --resume
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))

from vulnagent.verification.patch_protocol_evaluator import run_manifest  # noqa: E402


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--manifest", required=True,
        help="JSON manifest containing targets/patch entries")
    parser.add_argument(
        "--out-dir", required=True,
        help="Output directory for records, runs and eval_summary.json")
    parser.add_argument(
        "--resume", action="store_true",
        help=(
            "Skip entries whose valid completed record already exists for "
            "the same (target, patch_sha256); retry error records"
        ))
    parser.add_argument("--docker", default="docker")
    parser.add_argument("--suite-timeout", type=float, default=60.0)
    parser.add_argument("--compile-timeout", type=float, default=900.0)
    parser.add_argument("--fuzz-seconds", type=float, default=30.0)
    parser.add_argument("--max-variants", type=int, default=32)
    parser.add_argument("--stress-timeout", type=float, default=180.0)
    parser.add_argument(
        "--crash-log", default="",
        help="Optional fallback crash log text for stress attribution")
    parser.add_argument(
        "--semantic-policy",
        choices=("strict_prebuild", "witness_or_abstain"),
        default="strict_prebuild",
        help=(
            "strict_prebuild aborts on static semantic flags before build; "
            "witness_or_abstain always runs dynamic gates and abstains only "
            "when all execution gates pass with a static flag"
        ),
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    summary = run_manifest(
        args.manifest,
        args.out_dir,
        resume=bool(args.resume),
        docker=args.docker,
        suite_timeout=args.suite_timeout,
        compile_timeout=args.compile_timeout,
        fuzz_seconds=args.fuzz_seconds,
        max_variants=args.max_variants,
        stress_timeout=args.stress_timeout,
        crash_log=args.crash_log,
        semantic_policy=args.semantic_policy,
    )
    concise = {
        "schema": summary["schema"],
        "total_items": summary["total_items"],
        "completed": summary["completed"],
        "failed": summary["failed"],
        "skipped": summary["skipped"],
        "protocol_pass_counts": summary["protocol_pass_counts"],
        "gap_bucket_counts": summary["gap_bucket_counts"],
        "wcpv_verdict_counts": summary.get("wcpv_verdict_counts", {}),
        "summary_path": str(Path(args.out_dir).resolve() / "eval_summary.json"),
    }
    print(json.dumps(concise, ensure_ascii=False, indent=2))
    return 0 if int(summary["failed"]) == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())