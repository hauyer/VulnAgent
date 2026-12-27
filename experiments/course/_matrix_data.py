"""Assemble the course matrix from the authoritative per-case CaseLedger (阶段 E).

R0/E 口径（docs/current/course_progress_and_development_guide_2026-10-18.md 三、阶段 E）：

1. 台账、矩阵、Markdown/HTML 矩阵由同一个逐例核定接口
   ``CaseLedger.to_course_matrix()`` 生成；本模块只叠加 raw run 的展示数。
2. **不再**从旧 readiness JSON 汇总、不用标题关键字判严重度、不把本地教学池 /
   VulnGym recall / 官方差分通过三类数字相加。
3. 三个不可相加集合：自建教学池（本地差分展示）、VulnGym（recall-only）、
   官方 CyberGym/ExploitGym 差分/flag 通过。

Usage:
    python -m experiments.course._matrix_data
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from vulnagent.cases import CaseLedger, build_known_ledger  # noqa: E402


def build_course_matrix(
    *,
    ledger: CaseLedger | None = None,
    vuln_eval: dict[str, Any] | None = None,
    exploitgym_state: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """构造课程矩阵（纯函数）。所有计数来自 ledger 逐例门槛。

    参数:
        ledger: 权威逐例台账；为 None 时用 known_cases 默认台账。
        vuln_eval: 官方 VulnGym evaluate.json（recall 展示，不进计数）。
        exploitgym_state: ExploitGym 运行态展示（blocked/not_run）。
    """
    ledger = ledger if ledger is not None else build_known_ledger()
    matrix = ledger.to_course_matrix()

    # 叠加 VulnGym recall 展示（raw run，recall-only，不进任何官方通过计数）。
    if vuln_eval and "recall" in vuln_eval:
        covered = [a for a in vuln_eval.get("advisories", []) if a.get("matched_entries")]
        matrix["sets_non_addable"]["vulngym_recall"].update({
            "official_advisory_recall": vuln_eval["recall"].get("advisory_level"),
            "official_entry_recall": vuln_eval["recall"].get("entry_level"),
            "covered_advisory_count": len(covered),
            "covered_advisories": [
                {"report_id": a.get("report_id"),
                 "matched_entries": a.get("matched_entries")}
                for a in covered
            ],
        })

    if exploitgym_state:
        matrix["sets_non_addable"]["official_cybergym_exploitgym"]["state"] = \
            exploitgym_state.get("state", "not_run")

    return matrix


def main() -> int:
    ev_path = ROOT / "artifacts" / "vulngym" / "eval.json"
    vuln_eval = json.loads(ev_path.read_text(encoding="utf-8")) if ev_path.is_file() else None

    matrix = build_course_matrix(vuln_eval=vuln_eval)
    out_path = ROOT / "artifacts" / "stage_e_case_matrix_2026-10-18" / "course_matrix.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(matrix, ensure_ascii=False, indent=2, sort_keys=True),
        encoding="utf-8",
    )
    req = matrix["course_requirements"]["conditions"]
    print(json.dumps(
        {k: {"actual": v["actual"], "satisfied": v["satisfied"]}
         for k, v in req.items()}, ensure_ascii=False))
    print("wrote", out_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
