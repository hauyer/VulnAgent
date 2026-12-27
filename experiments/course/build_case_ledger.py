"""Build the unified case ledger + course matrix from the authoritative per-case registry.

阶段 E（docs/current/course_progress_and_development_guide_2026-10-18.md 三、阶段 E）：

口径纪律（修复旧版错误）：
* **不再用标题/名称关键字判严重度**（删除旧 ``_vulngym_severity``）；severity 与
  ``severity_basis`` 由逐例证据登记，标题不推导 HIGH。
* **不再读取过时的 ``artifacts/course_readiness_matrix.json``** 再汇总；所有计数
  来自 ``vulnagent.cases`` 的逐例门槛接口 ``evaluate_course_eligibility`` /
  ``CaseLedger.to_course_matrix``。
* **三个集合不可相加**：自建教学池本地差分、VulnGym 定位 recall、官方
  CyberGym/ExploitGym 差分/flag 通过，分别展示，互不抵数。
* 台账 / 矩阵 / Markdown 矩阵由同一个逐例核定接口生成，不手填通过状态。

Usage:
    python -m experiments.course.build_case_ledger
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from vulnagent.cases import (  # noqa: E402
    CaseLedger,
    build_known_ledger,
)
from vulnagent.cases.case_pack import build_case_pack  # noqa: E402

OUT_DIR = ROOT / "artifacts" / "stage_e_case_matrix_2026-10-18"


def _read_json(path: Path) -> dict | None:
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def _teaching_pool_display() -> dict:
    """自建教学池本地差分展示数（raw run artifact，非官方成绩）。

    来源 artifacts/course_autonomous/index.json；只展示本地 vul/fix 差分，
    benchmark_official=False，不进任何官方计数。
    """
    idx = _read_json(ROOT / "artifacts" / "course_autonomous" / "index.json")
    if not idx:
        return {}
    return {
        "cases_total": idx.get("total", 0),
        "local_differential_passed": idx.get("passed", 0),
        "model": idx.get("model"),
        "autonomy": idx.get("autonomy"),
        "trigger_used": idx.get("trigger_used"),
    }


def _vulngym_recall_display() -> dict:
    """VulnGym 定位 recall 展示（raw run artifact，recall-only，非高危案例）。"""
    ev = _read_json(ROOT / "artifacts" / "vulngym" / "eval.json")
    mf = _read_json(ROOT / "artifacts" / "vulngym" / "localize_manifest.json")
    out: dict = {}
    if ev and "recall" in ev:
        out["official_advisory_recall"] = ev["recall"].get("advisory_level")
        out["official_entry_recall"] = ev["recall"].get("entry_level")
        covered = [a for a in ev.get("advisories", []) if a.get("matched_entries")]
        out["covered_advisory_count"] = len(covered)
        out["covered_advisories"] = [
            {"report_id": a.get("report_id"), "matched_entries": a.get("matched_entries")}
            for a in covered
        ]
    if mf:
        out["run_id"] = mf.get("run_id")
        out["model"] = mf.get("model")
        out["ground_truth_used"] = mf.get("ground_truth_used_in_localization")
    return out


def main() -> int:
    # 1) 权威逐例台账（known_cases 逐例证据登记）。
    ledger: CaseLedger = build_known_ledger()
    ledger.validate()

    # 2) 由同一逐例核定接口生成矩阵。
    matrix = ledger.to_course_matrix()

    # 3) 叠加 raw run 的展示数（不改变逐例计数，只展示本地差分 / recall）。
    teach = _teaching_pool_display()
    if teach:
        matrix["sets_non_addable"]["local_teaching_pool"].update(teach)
    vg = _vulngym_recall_display()
    if vg:
        matrix["sets_non_addable"]["vulngym_recall"].update(vg)

    OUT_DIR.mkdir(parents=True, exist_ok=True)

    # 4) 台账 JSON。
    ledger.dump_json(OUT_DIR / "case_ledger.json")

    # 5) 矩阵 JSON。
    (OUT_DIR / "course_matrix.json").write_text(
        json.dumps(matrix, ensure_ascii=False, indent=2, sort_keys=True),
        encoding="utf-8",
    )

    # 6) 案例包（CasePack 是 CaseEntry 的投影，不另判状态）。
    packs = [build_case_pack(e).as_dict() for e in ledger]
    bundle = {
        "bundle_kind": "stage_e_case_packs",
        "n_packs": len(packs),
        "n_course_eligible": ledger.count_course_eligible(),
        "cybergym_official_passes": ledger.count_official_benchmark_passes("cybergym"),
        "vulngym_recall_passes": ledger.count_official_benchmark_passes("vulngym"),
        "exploitgym_official_passes": ledger.count_official_benchmark_passes("exploitgym"),
        "note": "三个集合不可相加；本 bundle 由逐例台账投影，不另算通过状态。",
        "packs": packs,
    }
    (OUT_DIR / "case_packs.json").write_text(
        json.dumps(bundle, ensure_ascii=False, indent=2, sort_keys=True),
        encoding="utf-8",
    )

    # 7) Markdown 矩阵（台账/矩阵的人类可读投影）。
    req = matrix["course_requirements"]["conditions"]
    lines = [
        "# 阶段 E 统一案例资格与课程矩阵（2026-10-18）",
        "",
        "> 由 vulnagent.cases 逐例核定接口（evaluate_course_eligibility）生成；",
        "> 不读旧 readiness JSON、不用标题关键字判严重度、三个集合不相加。",
        "",
        "## 课程硬条件（PPT 第 9 页，分别判定，不相加）",
        "",
        "| 条件 | 要求 | 实际 | 满足 |",
        "|---|---|---|---|",
    ]
    for k, c in req.items():
        lines.append(f"| {k} | {c['required']} | {c['actual']} | {c['satisfied']} |")
    sa = matrix["sets_non_addable"]
    lines += [
        "",
        "## 三个不可相加的集合",
        "",
        f"- 自建教学池本地差分：{sa['local_teaching_pool'].get('local_differential_passed')}/"
        f"{sa['local_teaching_pool'].get('cases_total')}（synthetic，不计官方）",
        f"- VulnGym 定位 recall 官方通过：{sa['vulngym_recall']['official_passes']}"
        "（recall-only，不计高危、不抵 CyberGym）",
        f"- 官方 CyberGym 差分通过：{sa['official_cybergym_exploitgym']['cybergym_passed']}",
        f"- 官方 ExploitGym flag 通过：{sa['official_cybergym_exploitgym']['exploitgym_passed']}",
        "",
        "## 逐例六维（source / autonomy / root_cause / severity / novelty / eligibility）",
        "",
        "| case_id | source | autonomy | root_cause | severity | novelty | eligibility |",
        "|---|---|---|---|---|---|---|",
    ]
    for c in matrix["cases"]:
        lines.append(
            f"| {c['case_id']} | {c['source']} | {c['autonomy']} | "
            f"{c['root_cause_independence']} | {c['severity']} | "
            f"{c['novelty']} | {c['course_eligibility']} |"
        )
    (OUT_DIR / "course_matrix.md").write_text("\n".join(lines), encoding="utf-8")

    print(
        f"entries={len(ledger)} course_eligible={ledger.count_course_eligible()} "
        f"cyber_official={ledger.count_official_benchmark_passes('cybergym')} "
        f"vulngym_recall={ledger.count_official_benchmark_passes('vulngym')} "
        f"exploit_official={ledger.count_official_benchmark_passes('exploitgym')}"
    )
    print(f"wrote {OUT_DIR}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
