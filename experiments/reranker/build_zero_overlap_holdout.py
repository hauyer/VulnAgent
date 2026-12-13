"""Freeze a repo-level zero-overlap VulnGym holdout without inventing cases.

The 184-report VulnGym file uses human project labels (``Flowise``,
``FlowiseAI/Flowise``, ``flowise``) that are not independent projects.  This
builder normalises ``repo_url`` first, then removes every repository that
appeared in the three conquest training batches and, by default, the already
evaluated P6 holdout.  If fewer than ``--min-projects`` repositories remain it
writes an explicit insufficiency report and never emits a manifest that would
misrepresent aliases as independent projects.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def project_key(value: object) -> str:
    text = str(value or "").strip().lower().rstrip("/")
    for prefix in (
        "https://github.com/", "http://github.com/", "github.com/",
    ):
        if text.startswith(prefix):
            text = text[len(prefix):]
            break
    return text.removesuffix(".git").rstrip("/")


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    rows = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


def _selected_report_ids(train_root: Path, batch_names: list[str]) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for name in batch_names:
        path = train_root / name / "case_selection.json"
        if not path.is_file():
            continue
        payload = json.loads(path.read_text(encoding="utf-8"))
        out[name] = {str(item) for item in payload.get("selected_report_ids", [])}
    return out


def _project_index(
    reports: list[dict[str, Any]],
) -> tuple[dict[str, list[dict[str, Any]]], dict[str, set[str]]]:
    by_repo: dict[str, list[dict[str, Any]]] = defaultdict(list)
    labels: dict[str, set[str]] = defaultdict(set)
    for row in reports:
        key = project_key(row.get("repo_url") or row.get("project"))
        if not key:
            continue
        by_repo[key].append(row)
        labels[key].add(str(row.get("project") or ""))
    return dict(by_repo), dict(labels)


def build(
    *,
    reports_path: Path,
    train_root: Path,
    out_dir: Path,
    min_projects: int,
    allow_p6: bool,
) -> dict[str, Any]:
    reports = _load_jsonl(reports_path)
    by_repo, labels = _project_index(reports)
    by_report_id = {
        str(row.get("report_id")): row for row in reports if row.get("report_id")
    }
    train_batches = [
        "2026-12-11-conquest-batch1",
        "2026-12-11-conquest-batch2",
        "2026-12-11-conquest-batch3",
    ]
    p6_batch = "2026-12-11-uncovered20-p6-semantic-neural-skeptic"
    selected = _selected_report_ids(train_root, train_batches + [p6_batch])
    train_repos: set[str] = set()
    for name in train_batches:
        train_repos |= {
            project_key(by_report_id[rid].get("repo_url") or by_report_id[rid].get("project"))
            for rid in selected.get(name, set()) if rid in by_report_id
        }
    p6_repos: set[str] = {
        project_key(by_report_id[rid].get("repo_url") or by_report_id[rid].get("project"))
        for rid in selected.get(p6_batch, set()) if rid in by_report_id
    }
    excluded = set(train_repos)
    if not allow_p6:
        excluded |= p6_repos
    candidates = sorted(
        (repo for repo in by_repo if repo and repo not in excluded),
        key=lambda repo: (len(by_repo[repo]), repo),
    )[:max(0, int(min_projects))]
    available = sorted(repo for repo in by_repo if repo and repo not in excluded)
    summary: dict[str, Any] = {
        "schema": "zero-overlap-holdout/1",
        "reports_path": str(reports_path),
        "reports_sha256": _sha256(reports_path),
        "reports_rows": len(reports),
        "repo_level_projects": len(by_repo),
        "training_repos": sorted(train_repos),
        "p6_repos": sorted(p6_repos),
        "excluded_repos": sorted(excluded),
        "available_repo_count": len(available),
        "available_repos": available,
        "min_projects": int(min_projects),
        "allow_p6": bool(allow_p6),
        "status": "ok" if len(available) >= int(min_projects) else "insufficient_projects",
        "reason": "" if len(available) >= int(min_projects) else (
            "zero-overlap repo count is below the requested minimum; "
            "project aliases were not counted as independent projects"),
        "selected_projects": [],
    }
    if len(available) < int(min_projects):
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "insufficiency.json").write_text(
            json.dumps(summary, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8")
        return summary

    selected_rows: list[dict[str, Any]] = []
    for repo in candidates:
        rows = sorted(by_repo[repo], key=lambda row: str(row.get("report_id") or ""))
        row_payload = [json.dumps(row, ensure_ascii=False, sort_keys=True) for row in rows]
        selected_rows.extend(rows)
        summary["selected_projects"].append({
            "repo": repo,
            "labels": sorted(labels.get(repo, set())),
            "reports": len(rows),
            "report_ids": [str(row.get("report_id") or "") for row in rows],
            "entry_ids": sorted({
                str(entry_id)
                for row in rows for entry_id in (row.get("entry_ids") or [])
            }),
            "commits": sorted({
                str(row.get("commit") or "") for row in rows if row.get("commit")
            }),
            "rows_sha256": hashlib.sha256(
                "\n".join(row_payload).encode("utf-8")).hexdigest(),
        })
    summary["selected_rows_sha256"] = hashlib.sha256(
        "\n".join(
            json.dumps(row, ensure_ascii=False, sort_keys=True)
            for row in selected_rows
        ).encode("utf-8")).hexdigest()
    summary["selected_reports"] = len(selected_rows)
    summary["project_overlap"] = sorted(
        {item["repo"] for item in summary["selected_projects"]} & excluded)
    summary["status"] = "ok" if not summary["project_overlap"] else "overlap_detected"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "manifest.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8")
    return summary


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--reports", required=True,
                        help="VulnGym reports.jsonl path")
    parser.add_argument("--train-root", default=str(ROOT / "artifacts/course_exam_v2"))
    parser.add_argument("--out", default=str(
        ROOT / "artifacts/experiments/zero_overlap_holdout_20261213"))
    parser.add_argument("--min-projects", type=int, default=20)
    parser.add_argument("--allow-p6", action="store_true",
                        help="allow the already evaluated P6 repositories")
    args = parser.parse_args()
    summary = build(
        reports_path=Path(args.reports),
        train_root=Path(args.train_root),
        out_dir=Path(args.out),
        min_projects=max(1, int(args.min_projects)),
        allow_p6=bool(args.allow_p6),
    )
    print(json.dumps({
        "status": summary["status"],
        "available_repo_count": summary["available_repo_count"],
        "min_projects": summary["min_projects"],
        "selected_projects": len(summary["selected_projects"]),
        "reason": summary["reason"],
        "out": args.out,
    }, ensure_ascii=False, indent=2))
    return 0 if summary["status"] == "ok" else 2


if __name__ == "__main__":
    raise SystemExit(main())
