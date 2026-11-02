"""Enrich VulnGym advisory titles in the NEW stage-E matrix from raw vendor entries.

阶段 E 修复：旧版读取并回写过时的 ``artifacts/course_readiness_matrix.json``。
现在只读 vendor/VulnGym 原始 entries.jsonl（事实源）与本阶段新产物
``artifacts/stage_e_case_matrix_2026-10-18/course_matrix.json``，把 advisory 的
project/repo/commit/title 补进 vulngym_recall.covered_advisories 展示，
不回写旧矩阵，不改变任何计数。

Usage:
    python -m experiments.course._matrix_titles
"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def main() -> int:
    matrix_path = ROOT / "artifacts" / "stage_e_case_matrix_2026-10-18" / "course_matrix.json"
    entries_path = ROOT / "vendor" / "VulnGym" / "data" / "entries.jsonl"
    if not matrix_path.is_file():
        print("missing", matrix_path, "(run build_case_ledger first)")
        return 1
    matrix = json.loads(matrix_path.read_text(encoding="utf-8"))

    rows: dict[str, dict] = {}
    if entries_path.is_file():
        for line in entries_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line:
                r = json.loads(line)
                rows[r["entry_id"]] = r

    vg = matrix["sets_non_addable"]["vulngym_recall"]
    for a in vg.get("covered_advisories", []):
        eids = a.get("matched_entries") or []
        first = rows.get(eids[0], {}) if eids else {}
        a["project"] = first.get("project", "")
        a["repo"] = first.get("repo_url", "")
        a["commit"] = (first.get("commit", "") or "")[:10]
        a["vuln_title"] = first.get("vuln_title", "")

    matrix_path.write_text(
        json.dumps(matrix, ensure_ascii=False, indent=2, sort_keys=True),
        encoding="utf-8",
    )
    for a in vg.get("covered_advisories", []):
        print(a.get("report_id"), "|", a.get("project"), "|", a.get("matched_entries"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
