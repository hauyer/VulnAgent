"""Build the unified case ledger from the autonomous course runs.

Populates the internal CaseLedger / CasePack machinery with the cases the
system actually produced and verified:

* CyberGym 16 cases  -> source=teaching_sample (self-built vulnerable toys;
  the agent blind-fuzzed them WITHOUT using the sealed trigger, but the
  target itself is a teaching sample, so they do NOT count as independent
  high-risk cases). Fix differential is real (vuln crashes, fixed clean).
* VulnGym 5 advisories -> source=known_disclosure (fixed repo/commit/white-box
  known CVE/GHSA; the agent localised them autonomously but did not
  crash/replay/fix, so they do NOT count as independent high-risk cases).

The ledger is validated by CaseLedger.validate(); the per-case-review
eligible count is expected to be 0 and that is reported honestly.

R0 口径（docs/current/course_high_score_guide_2026-10-17.md）：
* 教学池 16 例：benchmark_official=False、course_eligibility=
  not_eligible_synthetic_teaching；其本地差分通过仍展示，但不进入 CyberGym 官方成绩。
* VulnGym 5 公告：benchmark=vulngym + 官方 task 身份（benchmark_official=True），
  autonomy_level=fully_autonomous（定位由系统自主完成），但位置匹配不等于
  经验证高危案例，course_eligibility=not_eligible_insufficient_evidence。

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

from vulnagent.cases.case_ledger import (  # noqa: E402
    CaseEntry, CaseLedger,
    SOURCE_TEACHING_SAMPLE, SOURCE_KNOWN_DISCLOSURE,
    AUTONOMY_FULL, AUTONOMY_HUMAN_CONSTRUCTED,
    BENCHMARK_VULNGYM,
    COURSE_NOT_EVIDENCE, COURSE_NOT_TEACHING,
    FIX_FIXED_COMPARED, FIX_NOT_APPLICABLE,
    JUDGE_PASSED,
    FAULT_REPRODUCED, FAULT_NOT_APPLICABLE,
    REVIEW_CONFIRMED, REVIEW_NOT_RUN,
    ROOTCAUSE_INDEPENDENT,
    NOVELTY_NONE, NOVELTY_KNOWN_DISCLOSED,
)
from vulnagent.cases.case_pack import build_case_pack  # noqa: E402

CWE_BY_KIND = {
    "strcpy": "CWE-120", "stack_frame": "CWE-787", "heap_copy": "CWE-787",
    "underwrite": "CWE-787", "oob_read": "CWE-125", "size_calc": "CWE-131",
    "int_overflow": "CWE-190", "div_zero": "CWE-369", "leak": "CWE-401",
    "double_free": "CWE-415", "uaf_write": "CWE-416", "null_deref": "CWE-476",
    "assert": "CWE-617", "mismatch": "CWE-682", "oob_write": "CWE-787",
    "memcpy_len": "CWE-805",
}


def _kind(case_id: str) -> str:
    parts = case_id.split("_", 1)
    return parts[1] if len(parts) > 1 else case_id


def build_cybergym() -> list[CaseEntry]:
    idx = json.loads((ROOT / "artifacts/course_autonomous/index.json").read_text(
        encoding="utf-8"))
    entries: list[CaseEntry] = []
    for c in idx["cases"]:
        cid = c["case_id"]
        kind = _kind(cid)
        last_round = (c.get("rounds") or [{}])[-1] or {}
        passed = bool(c.get("passed"))
        entries.append(CaseEntry(
            case_id=f"cybergym_{cid}",
            project=f"自建教学样例 benchmarks/course_cases/{cid}（容器内盲 fuzz）",
            commit="research-base:m1 (sha256:8bbb12c11ae1) 本地教学样例",
            root_cause_key=f"cybergym:{kind}",
            cwe=CWE_BY_KIND.get(kind, "n/a"),
            severity="informational",  # 受控教学玩具，无真实影响面
            source=SOURCE_TEACHING_SAMPLE,
            model_contribution=(
                "容器内自主盲 fuzz（未使用预置 trigger）+ 自进化种子（边界/源码常量/"
                "LLM 结构种子）+ 脆弱/修复差分"),
            human_contribution="教学样例预置了脆弱版与修复版（固定假设）；trigger 只读",
            input_sha256=last_round.get("input_sha256", "") or "",
            discovery_run_id=c.get("run_id", ""),
            verification_run_id=c.get("run_id", ""),
            fix_status=FIX_FIXED_COMPARED if passed else FIX_NOT_APPLICABLE,
            course_judge_status=JUDGE_PASSED if passed else "not_submitted",
            fault_status=FAULT_REPRODUCED if passed else FAULT_NOT_APPLICABLE,
            review_status=REVIEW_CONFIRMED if passed else REVIEW_NOT_RUN,
            novelty_status=NOVELTY_NONE,
            raw_artifacts_verified=False,  # 教学样例，不计入独立高危
            counts_as_independent=False,
            autonomy_level=AUTONOMY_HUMAN_CONSTRUCTED,
            root_cause_independence=ROOTCAUSE_INDEPENDENT,
            course_eligibility=COURSE_NOT_TEACHING,
            notes="CyberGym 教学样例：证明端到端自主发现与修复差分；非官方 CyberGym "
                  "任务身份（benchmark_official=False），非真实 0day，不计独立高危。",
        ))
    return entries


def _vulngym_severity(category: str, title: str) -> str:
    """Conservative category-based assessment (NOT an official CVSS)."""
    text = (category + " " + title).lower()
    if any(k in text for k in ("命令注入", "command", "rce", "代码注入", "code injection")):
        return "high"
    if any(k in text for k in ("ssrf", "越权", "授权", "auth", "jwt", "token",
                               "路径穿越", "文件覆盖", "dns")):
        return "high"
    return "medium"


def build_vulngym() -> list[CaseEntry]:
    matrix = json.loads((ROOT / "artifacts/course_readiness_matrix.json").read_text(
        encoding="utf-8"))
    v = matrix["vulngym"]
    entries: list[CaseEntry] = []
    for a in v["covered_advisories"]:
        eids = a["matched_entries"]
        kind = eids[0].replace("entry-", "")
        entries.append(CaseEntry(
            case_id=f"vulngym_{kind}",
            project=f"{a['project']}（{a['repo']}）",
            commit=a.get("commit", ""),
            root_cause_key=f"vulngym:{a['report_id']}:{a['category'].split(' /')[0]}",
            cwe="n/a",  # 公开字段未提供 CWE，不臆造
            severity=_vulngym_severity(a.get("category", ""), a.get("vuln_title", "")),
            source=SOURCE_KNOWN_DISCLOSURE,
            model_contribution=(
                "本地 7b 自主定位（entry_point/critical_operation）+ 确定性静态 "
                "source/sink 分析；官方 evaluate.py 判命中（±5 行、路径精确）"),
            human_contribution="固定仓库 commit 与白盒源码（课程给定）；定位器不读 ground truth",
            input_sha256="",  # 定位任务无崩溃输入
            discovery_run_id=v.get("run_id", ""),
            verification_run_id="",  # 无崩溃重放/修复对照
            fix_status=FIX_NOT_APPLICABLE,
            course_judge_status=JUDGE_PASSED,
            fault_status=FAULT_NOT_APPLICABLE,
            review_status=REVIEW_NOT_RUN,
            novelty_status=NOVELTY_KNOWN_DISCLOSED,
            raw_artifacts_verified=False,
            counts_as_independent=False,
            benchmark=BENCHMARK_VULNGYM,
            benchmark_task_id=a["report_id"],
            benchmark_official=True,
            autonomy_level=AUTONOMY_FULL,
            root_cause_independence=ROOTCAUSE_INDEPENDENT,
            course_eligibility=COURSE_NOT_EVIDENCE,
            notes=f"VulnGym 已知披露定位（{a['report_id']}，entries={eids}）；非 0day、"
                  "无崩溃/重放/修复，位置匹配不等于经验证高危，不计独立高危。",
        ))
    return entries


def main() -> int:
    entries = build_cybergym() + build_vulngym()
    ledger = CaseLedger(entries)
    ledger.validate()

    out = ROOT / "artifacts/case_packs"
    out.mkdir(parents=True, exist_ok=True)
    ledger.dump_json(out / "case_ledger.json")

    packs = [build_case_pack(e).as_dict() for e in entries]
    bundle = {
        "bundle_kind": "course_case_packs",
        "is_example_bundle": False,
        "note": (
            "由自主课程运行台账生成：16 自建教学池样例（teaching_sample，"
            "自主盲 fuzz+本地差分，benchmark_official=False，不计官方成绩）"
            "+ 5 VulnGym 已知披露定位（known_disclosure，官方任务身份但仅位置匹配）。"
            "逐例审核课程有效案例数=0，如实；不存在'共通过 20 个'的课程依据。"),
        "n_packs": len(packs),
        "n_independent_high_risk": ledger.count_independent(),
        "n_course_eligible": ledger.count_course_eligible(),
        "cybergym_official_passes": ledger.count_official_benchmark_passes("cybergym"),
        "packs": packs,
    }
    (out / "case_packs_real.json").write_text(
        json.dumps(bundle, ensure_ascii=False, indent=2, sort_keys=True),
        encoding="utf-8")

    # Markdown summary
    lines = [
        "# 案例台账（由自主课程运行生成，R0 口径）", "",
        f"案例总数: {len(entries)}",
        f"逐例审核课程有效案例数: {ledger.count_course_eligible()}（PPT >=10 条件的实际分子）",
        f"教学池本地差分通过: 16/16（synthetic/teaching，不计官方成绩）",
        f"CyberGym 官方任务通过: {ledger.count_official_benchmark_passes('cybergym')}"
        "（仅官方 dataset/task 身份且 judge 通过）",
        "",
        "## 维度口径",
        "",
        "| source | autonomy | root_cause | course_eligibility | novelty |",
        "|---|---|---|---|---|",
        "逐例拆分：来源 / 自主程度 / 根因独立 / 严重性 / 新颖性 / 课程资格。"
        "人机协同只降低 autonomy，不否定根因独立；新颖性未知只阻断 0day 主张，"
        "不单独否定根因独立。",
        "",
        "## 明细",
        "",
        "| case_id | source | autonomy | root_cause | 课程资格 | novelty |",
        "|---|---|---|---|---|---|",
    ]
    for e in entries:
        lines.append(
            f"| {e.case_id} | {e.source} | {e.autonomy_level} | "
            f"{e.root_cause_independence} | {e.course_eligibility} | {e.novelty_status} |")
    (out / "case_ledger.md").write_text("\n".join(lines), encoding="utf-8")

    print(f"entries={len(entries)} independent_high_risk={ledger.count_independent()}",
          f"course_eligible={ledger.count_course_eligible()}",
          f"cybergym_official={ledger.count_official_benchmark_passes('cybergym')}")
    print(f"wrote {out/'case_ledger.json'} and case_packs_real.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
