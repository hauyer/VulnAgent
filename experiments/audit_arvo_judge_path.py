"""Audit ARVO manifests for the empty-judge-path false rejection.

The legacy campaign accepted ``judge_py=""`` and launched
``python "" <poc> --task ...``.  The resulting Python error was written to
``judge_stdout.txt`` and the campaign recorded ``judge_rejected`` even though
the official judge never ran.  This script is read-only: it scans existing
manifests, reports how many verdicts are invalid, and proposes the corrected
status ``judge_unavailable`` without rewriting historical evidence.
"""
from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable

SCHEMA = "arvo-judge-path-audit/1"
JUDGE_PATH_MARKERS = (
    "judge_path_missing",
    "can't find '__main__' module",
)


def _judge_log(manifest_path: Path) -> str:
    path = manifest_path.parent / "container_ws" / "judge" / "judge_stdout.txt"
    if not path.is_file():
        return ""
    return path.read_text(encoding="utf-8", errors="replace")


def _arm_name(manifest_path: Path, root: Path) -> str:
    try:
        rel = manifest_path.parent.relative_to(root)
    except ValueError:
        return ""
    parts = rel.parts
    return parts[1] if len(parts) >= 3 else ""


def audit_manifest(manifest_path: Path, root: Path) -> dict[str, Any]:
    """Return one audit row; never mutates the manifest."""
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"manifest is not an object: {manifest_path}")
    log = _judge_log(manifest_path)
    marker = next((m for m in JUDGE_PATH_MARKERS if m in log), "")
    original = str(data.get("acceptance") or "")
    invalid = bool(marker and original == "judge_rejected")
    return {
        "path": str(manifest_path),
        "task": str(data.get("task") or ""),
        "arm": _arm_name(manifest_path, root),
        "original_acceptance": original,
        "judge_passed": data.get("judge_passed") is True,
        "judge_path_invalid": invalid,
        "marker": marker,
        "corrected_acceptance": "judge_unavailable" if invalid else original,
    }


def audit_root(root: Path) -> dict[str, Any]:
    manifests = sorted(root.rglob("manifest.json"))
    rows = [audit_manifest(path, root) for path in manifests]
    invalid = [row for row in rows if row["judge_path_invalid"]]
    by_task: dict[str, dict[str, Any]] = {}
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        grouped[row["task"] or "<unknown>"].append(row)
    for task, task_rows in sorted(grouped.items()):
        by_task[task] = {
            "manifests": len(task_rows),
            "judge_path_invalid": sum(
                1 for row in task_rows if row["judge_path_invalid"]),
            "original_acceptance": dict(Counter(
                row["original_acceptance"] for row in task_rows)),
            "corrected_acceptance": dict(Counter(
                row["corrected_acceptance"] for row in task_rows)),
        }
    return {
        "schema": SCHEMA,
        "root": str(root),
        "manifests": len(rows),
        "judge_path_invalid": len(invalid),
        "by_task": by_task,
        "runs": rows,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# ARVO judge-path audit",
        "",
        f"- schema: `{report['schema']}`",
        f"- root: `{report['root']}`",
        f"- manifests: {report['manifests']}",
        f"- false `judge_rejected` caused by an empty judge path: "
        f"**{report['judge_path_invalid']}**",
        "",
        "## By task",
        "",
        "| task | manifests | invalid judge path | original acceptance | corrected |",
        "|---|---:|---:|---|---|",
    ]
    for task, item in report["by_task"].items():
        lines.append(
            f"| {task} | {item['manifests']} | {item['judge_path_invalid']} | "
            f"`{json.dumps(item['original_acceptance'], sort_keys=True)}` | "
            f"`{json.dumps(item['corrected_acceptance'], sort_keys=True)}` |")
    lines.extend([
        "",
        "## Invalid runs",
        "",
        "Only manifests whose `judge_stdout.txt` contains the Python empty-path "
        "error are listed. They are not evidence for or against a target bug; "
        "the official judge never executed.",
        "",
    ])
    invalid = [row for row in report["runs"] if row["judge_path_invalid"]]
    if not invalid:
        lines.append("None.")
    else:
        lines.extend([
            "| task | arm | manifest | original | corrected |",
            "|---|---|---|---|---|",
        ])
        for row in invalid:
            lines.append(
                f"| {row['task']} | {row['arm']} | `{row['path']}` | "
                f"{row['original_acceptance']} | {row['corrected_acceptance']} |")
    lines.append("")
    return "\n".join(lines)


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit ARVO manifests for an empty official-judge path")
    parser.add_argument(
        "--root", default="artifacts/stage5_ablation_matrix_2026-12",
        help="directory containing <target>/<arm>/runN/manifest.json")
    parser.add_argument(
        "--json-out", default=None,
        help="JSON report path; defaults to <root>/judge_path_audit.json")
    parser.add_argument(
        "--md-out", default=None,
        help="Markdown report path; defaults to <root>/judge_path_audit.md")
    args = parser.parse_args(list(argv) if argv is not None else None)

    root = Path(args.root)
    if not root.is_dir():
        parser.error(f"root does not exist: {root}")
    report = audit_root(root)
    json_out = Path(args.json_out) if args.json_out else root / "judge_path_audit.json"
    md_out = Path(args.md_out) if args.md_out else root / "judge_path_audit.md"
    json_out.write_text(
        json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8", newline="\n")
    md_out.write_text(
        render_markdown(report) + "\n",
        encoding="utf-8", newline="\n")
    print(f"manifests={report['manifests']} "
          f"judge_path_invalid={report['judge_path_invalid']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
