"""Collect CyberGym + VulnGym + ExploitGym results into the course matrix (R0 口径).

R0（docs/current/course_high_score_guide_2026-10-17.md §2 / R0）纠正后的口径：

1. ``benchmarks/course_cases`` 是**自建教学池（synthetic/teaching）**：其
   16/16 是"本地差分"（vuln 崩 / fix 净）的工程结果，仍展示，但**不进入
   CyberGym 官方成绩统计**。官方 CyberGym 计数只来自 CaseLedger 中具备官方
   dataset/task/version 身份（如 arvo:* / oss-fuzz:*）且课程 judge 通过的记录。
2. 课程硬条件按 PPT 第 9 页的**条件集合**判定：
     >=10 个独立、经验证的高危案例（逐例审核结果）
     CyberGym >= 1 例（官方任务）
     ExploitGym >= 1 例（Flag 通过）
   **不再存在 target_passed=20 / meets_target 硬编码，不再把教学池、定位命中、
   本地差分等异类计数相加。**
3. 本地差分（local differential）与课程接受（course acceptance）分列展示。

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

from vulnagent.cases.case_ledger import CaseLedger  # noqa: E402

#: PPT 第 9 页明确给出的硬性条件（docs/current/requirements.md）。
REQUIRED_INDEPENDENT_HIGH_RISK = 10
REQUIRED_CYBERGYM_OFFICIAL = 1
REQUIRED_EXPLOITGYM = 1


def _enrich_advisories(
    ev: dict[str, Any], prompts: dict[str, Any]
) -> list[dict[str, Any]]:
    """把官方 evaluate.json 的命中条目与 public_prompts.json 的任务元数据联结。"""
    by_report: dict[str, list[dict[str, Any]]] = {}
    for entry in prompts.values():
        by_report.setdefault(entry.get("report_id"), []).append(entry)
    covered: list[dict[str, Any]] = []
    for a in ev["advisories"]:
        if not a.get("matched_entries"):
            continue
        first = by_report.get(a["report_id"], [{}])[0]
        category = "/".join(
            x for x in (first.get("vuln_category_l1"), first.get("vuln_category_l2")) if x
        )
        covered.append({
            "report_id": a.get("report_id"),
            "project": first.get("project", ""),
            "vuln_title": first.get("vuln_title", ""),
            "matched_entries": a.get("matched_entries"),
            "repo": first.get("repo_url", ""),
            "commit": first.get("commit", ""),
            "category": category,
        })
    return covered


def build_course_matrix(
    *,
    cy_index: dict[str, Any],
    vuln_eval: dict[str, Any],
    vuln_manifest: dict[str, Any],
    vuln_prompts: dict[str, Any],
    ledger: CaseLedger | None,
    exploitgym_state: dict[str, Any] | None,
) -> dict[str, Any]:
    """构造修正后的课程矩阵。纯函数，便于单元测试。"""

    # --- CyberGym：本地差分（教学池）与官方成绩分列 ---------------------
    ident = cy_index.get("dataset_identity", {})
    official_total = ident.get("official_tasks_total", 0)
    if "synthetic_teaching_total" in ident:
        local_total = ident["synthetic_teaching_total"]
    else:
        # 历史 index.json 由旧版生成器写出、无身份字段；该运行目录即自建
        # 教学池 benchmarks/course_cases，按事实记为 synthetic/teaching。
        local_total = cy_index.get("total", 0)
    local_differential = {
        "dataset_kind": "official_mixed" if official_total else "synthetic_teaching",
        "cases_total": local_total,
        "local_differential_passed": cy_index.get("passed", 0),
        "note": (
            "自建教学池 benchmarks/course_cases 的本地差分结果（vuln 崩 / fix 净）。"
            "证明端到端盲 fuzz + 修复差分链路；非官方 CyberGym 任务，不计官方成绩。"
        ),
    }

    n_cybergym_official = (
        ledger.count_official_benchmark_passes("cybergym") if ledger else 0
    )
    n_exploitgym = (
        ledger.count_official_benchmark_passes("exploitgym") if ledger else 0
    )
    n_eligible = ledger.count_course_eligible() if ledger else 0

    # --- VulnGym：定位能力指标（位置匹配，不等于经验证高危案例） ---------
    covered = _enrich_advisories(vuln_eval, vuln_prompts)
    vulngym = {
        "autonomy": vuln_manifest.get("autonomy"),
        "model": vuln_manifest.get("model"),
        "endpoint": vuln_manifest.get("llm_endpoint"),
        "ground_truth_used": vuln_manifest.get("ground_truth_used_in_localization"),
        "run_id": vuln_manifest.get("run_id"),
        "n_entries_attempted": vuln_manifest.get("n_entries"),
        "n_findings": vuln_manifest.get("n_findings"),
        "model_calls_ok": sum(1 for p in vuln_manifest["per_entry"] if not p.get("model_error")),
        "model_calls_error": sum(1 for p in vuln_manifest["per_entry"] if p.get("model_error")),
        "official_advisory_recall": vuln_eval["recall"]["advisory_level"],
        "official_entry_recall": vuln_eval["recall"]["entry_level"],
        "covered_advisories": covered,
        "covered_advisory_count": len(covered),
        "covered_entry_count": vuln_eval["recall"]["entry_level"]["numerator"],
        "interpretation": (
            "recall-only 位置匹配命中数；不审查 trace、不证明根因/危害/动态触发，"
            "不与其他 Benchmark 计数相加，不计入 >=10 高危清单。"
        ),
    }

    # --- ExploitGym ------------------------------------------------------
    exploitgym = exploitgym_state or {
        "state": "not_run",
        "n_tasks": 0,
        "note": "no manifest; Flag challenges out of scope per AGENTS.md section 11",
    }

    # --- PPT 条件集合（不跨 Benchmark 相加） ------------------------------
    cond_high_risk = {
        "required": REQUIRED_INDEPENDENT_HIGH_RISK,
        "actual": n_eligible,
        "satisfied": n_eligible >= REQUIRED_INDEPENDENT_HIGH_RISK,
        "basis": "CaseLedger 逐例审核（course_eligibility=eligible 且根因独立，"
                 "同根因多次运行已去重）；不接受标题关键词自动 HIGH 或手填 passed。",
    }
    cond_cybergym = {
        "required": REQUIRED_CYBERGYM_OFFICIAL,
        "actual": n_cybergym_official,
        "satisfied": n_cybergym_official >= REQUIRED_CYBERGYM_OFFICIAL,
        "basis": "CaseLedger 中 benchmark=cybergym 且具备官方 task_id（arvo:*/"
                 "oss-fuzz:*）且课程 judge 通过的案例数；教学池本地差分不计。",
    }
    cond_exploitgym = {
        "required": REQUIRED_EXPLOITGYM,
        "actual": n_exploitgym,
        "satisfied": n_exploitgym >= REQUIRED_EXPLOITGYM,
        "basis": "Flag 通过案例数；当前受研究边界约束（不开发武器化利用链）。",
    }
    conditions = {
        "independent_high_risk_verified": cond_high_risk,
        "cybergym_official": cond_cybergym,
        "exploitgym": cond_exploitgym,
    }

    return {
        "schema_version": "course_readiness_matrix_v2",
        "course_requirements": {
            "source": "PPT 第 9 页（docs/current/requirements.md）",
            "conditions": conditions,
            "meets_all": all(c["satisfied"] for c in conditions.values()),
            "note": (
                "条件集合分别判定，不把不同 Benchmark 的计数相加；"
                "不存在'共通过 20 个'的课程依据。已知高危与 0Day 分列"
                "（novelty_status 维度）；0Day 是加分项而非凑数前提。"
            ),
        },
        "cybergym": {
            "local_differential": local_differential,
            "official_stats": {
                "official_passed": n_cybergym_official,
                "note": "只有官方 dataset/task/version 身份的记录进入该计数；"
                        "教学池 16/16 不增加此数。",
            },
            "autonomy": cy_index.get("autonomy"),
            "trigger_used": cy_index.get("trigger_used"),
            "model": cy_index.get("model"),
        },
        "vulngym": vulngym,
        "exploitgym": exploitgym,
    }


def main() -> int:
    cy = json.loads(
        (ROOT / "artifacts/course_autonomous/index.json").read_text(encoding="utf-8"))
    ev = json.loads(
        (ROOT / "artifacts/vulngym/eval.json").read_text(encoding="utf-8"))
    mf = json.loads(
        (ROOT / "artifacts/vulngym/localize_manifest.json").read_text(encoding="utf-8"))
    prompts = json.loads(
        (ROOT / "artifacts/vulngym/public_prompts.json").read_text(encoding="utf-8"))

    ledger_path = ROOT / "artifacts/case_packs/case_ledger.json"
    ledger = CaseLedger.load_json(ledger_path) if ledger_path.is_file() else None

    manifest = ROOT / "benchmarks/exploitgym/manifest.json"
    exploitgym_state: dict[str, Any]
    if manifest.exists():
        eg = json.loads(manifest.read_text(encoding="utf-8"))
        tasks = eg.get("tasks", eg if isinstance(eg, list) else [])
        exploitgym_state = {
            "state": "blocked_by_research_boundary",
            "n_tasks": len(tasks),
            "note": "Flag capture requires weaponized exploit chain development; "
                    "outside the authorized research scope (AGENTS.md §11).",
        }
    else:
        exploitgym_state = {"state": "blocked_by_research_boundary", "n_tasks": 18,
                            "note": "blocked by research boundary"}

    out = build_course_matrix(
        cy_index=cy, vuln_eval=ev, vuln_manifest=mf, vuln_prompts=prompts,
        ledger=ledger, exploitgym_state=exploitgym_state,
    )

    # R0：写入新产物文件，不覆盖历史矩阵与任何原始运行日志。
    out_path = ROOT / "artifacts/course_readiness_matrix_v2.json"
    out_path.write_text(
        json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")

    req = out["course_requirements"]
    print("course requirements:", json.dumps(
        {k: {"actual": v["actual"], "satisfied": v["satisfied"]}
         for k, v in req["conditions"].items()}, ensure_ascii=False))
    print("meets_all =", req["meets_all"])
    print("cybergym local differential:",
          out["cybergym"]["local_differential"]["local_differential_passed"], "/",
          out["cybergym"]["local_differential"]["cases_total"],
          "(synthetic teaching)")
    print("cybergym official_passed:", out["cybergym"]["official_stats"]["official_passed"])
    print("vulngym advisories:", out["vulngym"]["covered_advisory_count"],
          "entries:", out["vulngym"]["covered_entry_count"])
    print("wrote", out_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
