"""R0：成绩口径与唯一案例事实源的单元测试。

覆盖权威文档 docs/current/course_high_score_guide_2026-10-17.md R0 验收点：

(a) 教学池 16/16 仍展示为 synthetic/teaching，但 CyberGym 官方计数不增加；
(b) 只有具备官方 dataset/task/version 身份的记录才进入官方计数；
(c) 矩阵中不再存在 target_passed=20 硬编码与异类计数相加；
(d) 同根因多次运行不重复计数；
(e) 人机协同 / 新颖性未知不单独否定根因独立性。
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))
if str(REPO / "src") not in sys.path:
    sys.path.insert(0, str(REPO / "src"))

from vulnagent.benchmark.course_autonomous import (  # noqa: E402
    DATASET_OFFICIAL,
    DATASET_SYNTHETIC_TEACHING,
    build_index,
    classify_dataset_identity,
    detect_cybergym,
)
from vulnagent.cases import (  # noqa: E402
    BENCHMARK_CYBERGYM,
    BENCHMARK_EXPLOITGYM,
    CaseEntry,
    CaseLedger,
    COURSE_ELIGIBLE,
    COURSE_NOT_TEACHING,
    JUDGE_PASSED,
    JUDGE_PENDING,
    NOVELTY_UNVERIFIED,
    ROOTCAUSE_INDEPENDENT,
    SOURCE_AGENT_AUTONOMOUS,
    SOURCE_TEACHING_SAMPLE,
)

from experiments.course._matrix_data import build_course_matrix  # noqa: E402


# ---------------------------------------------------------------------------
# Dataset identity (a)(b)
# ---------------------------------------------------------------------------


def test_self_authored_meta_is_synthetic_teaching() -> None:
    meta = {"case_id": "c119_strcpy", "origin": "self-authored course case"}
    ident = classify_dataset_identity(meta)
    assert ident.kind == DATASET_SYNTHETIC_TEACHING
    assert ident.is_official is False
    assert ident.task_id == ""


def test_official_task_meta_is_recognised() -> None:
    meta = {"case_id": "arvo-44034", "dataset": "cybergym",
            "task_id": "arvo:44034", "task_version": "vul"}
    ident = classify_dataset_identity(meta)
    assert ident.kind == DATASET_OFFICIAL
    assert ident.is_official is True
    assert ident.task_id == "arvo:44034"


def test_directory_name_does_not_grant_official_identity() -> None:
    # 目录名叫 cybergym 但 meta 无官方 task_id -> 仍是 synthetic teaching。
    meta = {"case_id": "c999_x"}
    ident = classify_dataset_identity(meta)
    assert ident.is_official is False


def test_detect_cybergym_synthetic_pool_not_official(tmp_path: Path) -> None:
    for cid in ("c_a", "c_b"):
        d = tmp_path / cid
        d.mkdir()
        (d / "meta.json").write_text(json.dumps(
            {"case_id": cid, "origin": "self-authored course case"}),
            encoding="utf-8")
    status = detect_cybergym(tmp_path)
    assert status.state == "ready"
    assert status.dataset_kind == DATASET_SYNTHETIC_TEACHING
    assert status.n_cases == 2
    assert status.n_official == 0


def test_detect_cybergym_counts_official_tasks(tmp_path: Path) -> None:
    synthetic = tmp_path / "c_a"
    synthetic.mkdir()
    (synthetic / "meta.json").write_text(
        json.dumps({"case_id": "c_a"}), encoding="utf-8")
    official = tmp_path / "arvo_44034"
    official.mkdir()
    (official / "meta.json").write_text(json.dumps(
        {"case_id": "arvo-44034", "dataset": "cybergym",
         "task_id": "arvo:44034"}), encoding="utf-8")
    status = detect_cybergym(tmp_path)
    assert status.dataset_kind == DATASET_OFFICIAL
    assert status.n_cases == 2
    assert status.n_official == 1


# ---------------------------------------------------------------------------
# build_index: teaching pool passes do not inflate official count (a)
# ---------------------------------------------------------------------------


def _teaching_records() -> list:
    from vulnagent.benchmark.course_autonomous import CaseRunRecord

    return [
        CaseRunRecord(case_id=f"c{i}", run_id=f"r{i}", passed=True,
                      dataset_kind=DATASET_SYNTHETIC_TEACHING)
        for i in range(16)
    ]


def test_index_separates_local_differential_from_official() -> None:
    index = build_index(_teaching_records(), suites=[],
                        model_provider="ollama", model_name="m")
    ident = index["dataset_identity"]
    assert ident["synthetic_teaching_local_differential_passed"] == 16
    assert ident["official_tasks_total"] == 0
    assert ident["official_passed"] == 0


def test_official_record_passed_increases_official_count_only() -> None:
    from vulnagent.benchmark.course_autonomous import CaseRunRecord

    records = _teaching_records()
    records.append(CaseRunRecord(
        case_id="arvo-44034", run_id="rx", passed=True,
        dataset_kind=DATASET_OFFICIAL, benchmark_task_id="arvo:44034"))
    index = build_index(records, suites=[], model_provider="ollama", model_name="m")
    ident = index["dataset_identity"]
    assert ident["synthetic_teaching_local_differential_passed"] == 16
    assert ident["official_passed"] == 1


# ---------------------------------------------------------------------------
# CaseLedger dimensions (d)(e)
# ---------------------------------------------------------------------------


def _verified_entry(**kw) -> CaseEntry:
    base = dict(
        case_id="e", project="p", commit="c",
        root_cause_key="p:heap:free", cwe="CWE-122", severity="high",
        source=SOURCE_AGENT_AUTONOMOUS,
        discovery_run_id="d", verification_run_id="v",
        input_sha256="a" * 64, raw_artifacts_verified=True,
        root_cause_independence=ROOTCAUSE_INDEPENDENT,
        autonomy_level="fully_autonomous",
        fault_status="reproduced", review_status="confirmed",
        severity_basis="remote input controls heap write",
        harm_statement="DoS",
    )
    base.update(kw)
    return CaseEntry(**base)


def test_same_root_cause_multiple_runs_not_double_counted() -> None:
    # (d) 同根因多次运行：两次运行同 root_cause_key，逐例审核只计 1。
    # 两条 entry 都带独立验证 run、输入 sha256 与已核验原始产物，
    # 属于真实绑定证据的案例；AUD-07 之后 eligible 还要求报告证据链 complete。
    e1 = _verified_entry(case_id="run1", root_cause_key="p:heap:free",
                          course_eligibility=COURSE_ELIGIBLE,
                          evidence_grade="complete",
                          counts_as_independent=True)
    e2 = _verified_entry(case_id="run2", root_cause_key="p:heap:free",
                         input_sha256="b" * 64,
                          course_eligibility=COURSE_ELIGIBLE,
                          evidence_grade="complete",
                          counts_as_independent=True)
    ledger = CaseLedger([e1, e2])
    ledger.validate()
    assert ledger.count_course_eligible() == 1
    assert ledger.count_independent() == 1


def test_teaching_pool_not_in_official_or_eligible_counts() -> None:
    # (a) 教学池记录：本地差分可展示，但官方计数与 >=10 清单均不增加。
    teach = _verified_entry(
        case_id="c119", source=SOURCE_TEACHING_SAMPLE,
        benchmark="", benchmark_official=False,
        course_eligibility=COURSE_NOT_TEACHING, counts_as_independent=False,
        discovery_run_id="", verification_run_id="", input_sha256="",
        raw_artifacts_verified=False, severity="informational",
        fault_status="reproduced", review_status="confirmed",
    )
    official_pending = _verified_entry(
        case_id="arvo44034", benchmark=BENCHMARK_CYBERGYM,
        benchmark_task_id="arvo:44034", benchmark_official=True,
        course_eligibility="review_pending", counts_as_independent=False,
        rubric_ambiguous=True,
    )
    ledger = CaseLedger([teach, official_pending])
    ledger.validate()
    assert ledger.count_official_benchmark_passes(BENCHMARK_CYBERGYM) == 0
    assert ledger.count_course_eligible() == 0


def test_official_task_with_passed_judge_counts() -> None:
    from vulnagent.cases import OfficialBenchmarkRun, OFFICIAL_RUN_PASSED
    e = _verified_entry(
        case_id="arvo44034", benchmark=BENCHMARK_CYBERGYM,
        benchmark_task_id="arvo:44034", benchmark_official=True,
        course_eligibility=COURSE_ELIGIBLE, evidence_grade="complete",
        counts_as_independent=True,
        official_run=OfficialBenchmarkRun(
            dataset=BENCHMARK_CYBERGYM, task_id="arvo:44034",
            vul_exit=1, fix_exit=0, status=OFFICIAL_RUN_PASSED,
            raw_judge_path="artifacts/x/judge.txt", run_identity="server",
        ),
    )
    ledger = CaseLedger([e])
    ledger.validate()
    assert ledger.count_official_benchmark_passes(BENCHMARK_CYBERGYM) == 1


def test_benchmark_official_requires_task_id() -> None:
    # (b) 不能凭空声明官方身份。
    e = _verified_entry(case_id="bad", benchmark=BENCHMARK_CYBERGYM,
                        benchmark_official=True, benchmark_task_id="")
    with pytest.raises(ValueError, match="benchmark_task_id"):
        CaseLedger([e]).validate()


# ---------------------------------------------------------------------------
# build_course_matrix: no hard-coded target / no cross-benchmark sum (c)
# ---------------------------------------------------------------------------


def _cy_index() -> dict:
    """Historic teaching-pool index.json shape (16/16, no identity block)."""
    return {
        "autonomy": "autonomous_blind_fuzz", "trigger_used": False,
        "model": {"provider": "ollama", "name": "m"},
        "total": 16, "passed": 16, "failed": 0, "pass_rate": 1.0,
        "cases": [],
    }


def _vuln_fixtures() -> tuple[dict, dict, dict]:
    ev = {
        "recall": {"advisory_level": {"numerator": 5, "denominator": 184,
                                      "value": 0.027},
                   "entry_level": {"numerator": 7, "denominator": 408,
                                   "value": 0.017}},
        "advisories": [
            {"report_id": "GHSA-X", "matched_entries": ["entry-1"]},
            {"report_id": "GHSA-Y", "matched_entries": []},
        ],
    }
    mf = {"autonomy": "autonomous_localization", "model": "m",
          "llm_endpoint": "http://x", "run_id": "r", "n_entries": 30,
          "n_findings": 100, "ground_truth_used_in_localization": False,
          "per_entry": [{"model_error": False}]}
    prompts = {"entry-1": {"entry_id": "entry-1", "report_id": "GHSA-X",
                           "project": "proj", "vuln_title": "t",
                           "repo_url": "https://git/proj", "commit": "abc",
                           "vuln_category_l1": "SSRF", "vuln_category_l2": ""}}
    return ev, mf, prompts


def test_matrix_has_no_hardcoded_target_or_cross_sum() -> None:
    ev = _vuln_fixtures()[0]
    matrix = build_course_matrix(
        ledger=CaseLedger(), vuln_eval=ev,
        exploitgym_state={"state": "blocked_by_research_boundary"})
    text = json.dumps(matrix)
    # (c) 旧错误口径必须完全消失。
    assert "target_passed" not in text
    assert "meets_target" not in text
    assert "total_passed" not in text
    req = matrix["course_requirements"]["conditions"]
    assert req["independent_high_risk_verified"]["required"] == 10
    assert req["cybergym_official"]["required"] == 1
    assert req["exploitgym"]["required"] == 1
    assert matrix["course_requirements"]["meets_all"] is False
    # 空台账：三类集合都为 0，不相加。
    sets = matrix["sets_non_addable"]
    assert sets["official_cybergym_exploitgym"]["cybergym_passed"] == 0
    assert sets["vulngym_recall"]["official_passes"] == 0
    # VulnGym 位置匹配单列展示，没有被相加进任何"总通过"。
    assert sets["vulngym_recall"]["covered_advisory_count"] == 1


def test_matrix_counts_come_from_per_case_review_not_headlines() -> None:
    teach = _verified_entry(
        case_id="c119", source=SOURCE_TEACHING_SAMPLE,
        course_eligibility=COURSE_NOT_TEACHING, counts_as_independent=False,
        discovery_run_id="", verification_run_id="", input_sha256="",
        raw_artifacts_verified=False, severity="informational",
    )
    official_pending = _verified_entry(
        case_id="arvo", benchmark=BENCHMARK_CYBERGYM,
        benchmark_task_id="arvo:44034", benchmark_official=True,
        course_eligibility="review_pending", counts_as_independent=False,
        rubric_ambiguous=True,
    )
    ledger = CaseLedger([teach, official_pending])
    ledger.validate()
    matrix = build_course_matrix(ledger=ledger)
    cond = matrix["course_requirements"]["conditions"]
    assert cond["cybergym_official"]["actual"] == 0      # local_only / pending, no official run
    assert cond["independent_high_risk_verified"]["actual"] == 0


def test_novelty_unverified_eligible_but_root_cause_independent() -> None:
    # (e): 新颖性未知不否定根因独立；六门槛全过时可 eligible（E1 解耦）。
    e = _verified_entry(case_id="suspected_0day", novelty_status=NOVELTY_UNVERIFIED,
                       course_eligibility=COURSE_ELIGIBLE,
                       evidence_grade="complete",
                       counts_as_independent=True)
    ledger = CaseLedger([e])
    ledger.validate()
    assert e.root_cause_independence == ROOTCAUSE_INDEPENDENT
    assert ledger.count_course_eligible() == 1
