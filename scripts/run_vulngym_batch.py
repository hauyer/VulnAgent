"""Run one VulnGym batch and print the official hit summary.

This is a thin operator wrapper around
``vulnagent.benchmark.course_vulngym_batch``.  It keeps a separate history root
by default, so exploratory runs do not consume the main course ledger.

Examples:
    python scripts/run_vulngym_batch.py --reports GHSA-AAAA-BBBB-CCCC
    python scripts/run_vulngym_batch.py --reports-file reports.txt \
        --offline-cache artifacts/course_exam/2026-11-14-vulngym-big20/source_cache
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _parse_reports(args: argparse.Namespace) -> list[str]:
    values: list[str] = []
    for item in args.reports or []:
        values.extend(part.strip() for part in item.split(",") if part.strip())
    if args.reports_file:
        for line in Path(args.reports_file).read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                values.append(line)
    return list(dict.fromkeys(values))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reports", action="append", default=[],
                        help="comma-separated GHSA report IDs; repeatable")
    parser.add_argument("--reports-file", type=Path,
                        help="one GHSA report ID per line")
    parser.add_argument("--offline-cache", type=Path, action="append",
                        help="source cache root from a previous run; repeatable")
    parser.add_argument("--allow-downloads", action="store_true",
                        help="allow codeload downloads when cache misses")
    parser.add_argument("--out", type=Path,
                        help="output directory (default: artifacts/course_exam/<utc>-vulngym)")
    parser.add_argument("--history-root", type=Path,
                        help="selection history root (default: <out>-history)")
    parser.add_argument("--provider", default="deepseek")
    parser.add_argument("--model", default="deepseek-chat")
    parser.add_argument("--localization-mode", default="window",
                        choices=("window", "two_stage", "two_stage_select",
                                 "interactive_code_browser"))
    parser.add_argument("--max-findings", type=int, default=200)
    parser.add_argument("--reasoning-effort", default="high")
    parser.add_argument("--max-output-tokens", type=int, default=16384)
    args = parser.parse_args()

    reports = _parse_reports(args)
    if not reports:
        parser.error("provide --reports or --reports-file")

    out = (args.out or (ROOT / "artifacts" / "course_exam" /
                        f"{_stamp()}-vulngym")).resolve()
    history = (args.history_root or Path(f"{out}-history")).resolve()
    out.mkdir(parents=True, exist_ok=True)
    history.mkdir(parents=True, exist_ok=True)

    cmd = [
        sys.executable, "-m", "vulnagent.benchmark.course_vulngym_batch",
        "--vendor", str(ROOT / "vendor" / "VulnGym"),
        "--out", str(out),
        "--provider", args.provider,
        "--model", args.model,
        "--reasoning-effort", args.reasoning_effort,
        "--max-output-tokens", str(args.max_output_tokens),
        "--max-findings", str(args.max_findings),
        "--localization-mode", args.localization_mode,
        "--only-reports", ",".join(reports),
        "--case-history-root", str(history),
    ]
    for cache_root in args.offline_cache or []:
        cmd += ["--offline-cache", str(cache_root.resolve())]
    if args.allow_downloads:
        cmd.append("--allow-downloads")

    print("RUN:", " ".join(cmd), flush=True)
    completed = subprocess.run(cmd, cwd=ROOT)
    manifest_path = out / "manifest.json"
    if not manifest_path.is_file():
        print(f"\nNo manifest written. Exit={completed.returncode}; inspect {out}.")
        return completed.returncode or 1

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    covered = list(manifest.get("covered_report_ids") or [])
    print("\n=== VulnGym summary ===")
    print(f"out:       {out}")
    print(f"manifest:  {manifest_path}")
    print(f"reports:   {len(reports)} selected")
    print(f"findings:  {manifest.get('n_findings', 0)}")
    print(f"hits:      {len(covered)}")
    for report_id in covered:
        print(f"  HIT {report_id}")
    if not covered:
        print("  no covered report in this sample")
    print("\nNext: refresh examples/Word report only after a real hit:")
    print("  python scripts/build_examples.py")
    print("  python scripts/make_stage_report_docx.py")
    return 0 if completed.returncode == 0 else completed.returncode


if __name__ == "__main__":
    raise SystemExit(main())
