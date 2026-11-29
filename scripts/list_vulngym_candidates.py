"""List un-consumed VulnGym report candidates for the operator.

The default history root is artifacts/course_exam, which includes exploratory
runs.  Use --cached to show only commits already present in a source cache.
"""

from __future__ import annotations

import argparse
from pathlib import Path

from vulnagent.benchmark.course_vulngym_batch import (
    load_consumed_case_history,
    load_redacted_candidates,
)

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--history-root", type=Path,
                        default=ROOT / "artifacts" / "course_exam")
    parser.add_argument("--cache", type=Path, action="append", default=[],
                        help="source cache root; repeatable")
    parser.add_argument("--cached", action="store_true",
                        help="only show reports whose commit is in --cache")
    parser.add_argument("--limit", type=int, default=40)
    args = parser.parse_args()

    history = load_consumed_case_history(args.history_root)
    fresh = load_redacted_candidates(
        ROOT / "vendor" / "VulnGym" / "data" / "entries.jsonl",
        selection_mode="blind_public",
        selection_seed="operator-list",
        exclude_report_ids=history.report_ids,
        exclude_entry_ids=history.entry_ids,
    )
    cached_commits: set[str] = set()
    for cache in args.cache:
        if not cache.is_dir():
            continue
        for directory in cache.iterdir():
            if directory.is_dir() and "__" in directory.name:
                cached_commits.add(directory.name.rsplit("__", 1)[1][:12])

    rows: dict[str, dict] = {}
    for item in fresh:
        report_id = item.get("report_id")
        if not report_id:
            continue
        row = rows.setdefault(report_id, {
            "report_id": report_id,
            "project": item.get("project") or "?",
            "commit": (item.get("commit") or "")[:12],
            "entries": 0,
        })
        row["entries"] += 1
    ordered = sorted(rows.values(), key=lambda r: (r["entries"], r["project"]))
    if args.cached:
        ordered = [r for r in ordered if r["commit"] in cached_commits]
    for row in ordered[: args.limit]:
        marker = "cached" if row["commit"] in cached_commits else "download"
        print(
            f"{row['report_id']:24s} {row['project'][:24]:24s} "
            f"entries={row['entries']:2d} {marker:8s} commit={row['commit']}"
        )
    print(f"\n{len(ordered)} candidates; showing {min(args.limit, len(ordered))}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
