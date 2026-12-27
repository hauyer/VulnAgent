"""Unified case ledger tests.

口径纪律见 docs/current/case_ledger.md 与 AGENTS.md §8/§9：
- c119 是自建教学样例，不得写成真实开源独立发现；
- arvo:44034 是人機协同（模型初稿失败、人工补全），不得称 Agent 自主；
- source=agent_autonomous 的 entry 必须有 discovery/verification run id 证据；
- 同 root_cause_key 不重复计数为两个独立案例。
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vulnagent.cases import (
    CaseEntry,
    CaseLedger,
    SOURCE_AGENT_AUTONOMOUS,
    SOURCE_HUMAN_AI_COLLAB,
    SOURCE_TEACHING_SAMPLE,
    build_known_ledger,
)


def _c119() -> CaseEntry:
    ledger = build_known_ledger()
    entry = ledger.get("c119_strcpy")
    assert entry is not None, "c119_strcpy must be registered in known_cases"
    return entry


def test_c119_is_teaching_sample_not_independent() -> None:
    entry = _c119()
    assert entry.source == SOURCE_TEACHING_SAMPLE
    assert entry.source == "teaching_sample"
    # c119 是自建教学样例，不能计入真实开源独立发现。
    assert entry.counts_as_independent is False


def test_arvo_is_human_ai_collab() -> None:
    ledger = build_known_ledger()
    entry = ledger.get("cybergym_arvo_44034")
    assert entry is not None, "cybergym_arvo_44034 must be registered"
    assert entry.source == SOURCE_HUMAN_AI_COLLAB
    assert entry.source == "human_ai_collab"
    # 人工贡献必须如实写：模型初稿失败，人工补全输入。
    assert entry.human_contribution.strip(), "human_contribution must be non-empty"
    assert "人工" in entry.human_contribution or "manual" in entry.human_contribution.lower()
    assert entry.counts_as_independent is False


def test_no_case_labeled_agent_autonomous_without_evidence() -> None:
    # 1) 已知台账里所有 agent_autonomous entry 都必须有 discovery + verification run id。
    ledger = build_known_ledger()
    ledger.validate()  # 已知台账本身必须通过校验（含此不变量）
    for e in ledger:
        if e.source == SOURCE_AGENT_AUTONOMOUS:
            assert e.discovery_run_id.strip(), f"{e.case_id}: missing discovery_run_id"
            assert e.verification_run_id.strip(), f"{e.case_id}: missing verification_run_id"

    # 2) 反例：构造一个缺 run id 的 agent_autonomous entry，validate() 必须拒绝。
    bad = CaseEntry(
        case_id="bad_auto",
        project="x",
        commit="x",
        root_cause_key="x:y:z",
        cwe="CWE-121",
        severity="high",
        source=SOURCE_AGENT_AUTONOMOUS,
        discovery_run_id="",          # 缺失
        verification_run_id="run-1",
        counts_as_independent=False,
    )
    with pytest.raises(ValueError):
        CaseLedger([bad]).validate()

    bad2 = CaseEntry(
        case_id="bad_auto2",
        project="x",
        commit="x",
        root_cause_key="x:y:w",
        cwe="CWE-121",
        severity="high",
        source=SOURCE_AGENT_AUTONOMOUS,
        discovery_run_id="run-1",
        verification_run_id="",       # 缺失
        counts_as_independent=False,
    )
    with pytest.raises(ValueError):
        CaseLedger([bad2]).validate()


def test_root_cause_key_dedup() -> None:
    from vulnagent.cases import COURSE_ELIGIBLE, ROOTCAUSE_INDEPENDENT

    # 两个 entry 同 root_cause_key（同一故障的两个输入/两次运行），
    # 即使都标 counts_as_independent=True，也只能算 1 个独立案例。
    key = "same_project:stack_overflow:parse_buf"
    gate = dict(
        fault_status="reproduced", review_status="confirmed",
        severity_basis="basis", harm_statement="harm",
    )
    e1 = CaseEntry(
        case_id="a", project="p", commit="c", root_cause_key=key,
        cwe="CWE-121", severity="high", source=SOURCE_AGENT_AUTONOMOUS,
        discovery_run_id="d1", verification_run_id="v1",
        input_sha256="a" * 64, raw_artifacts_verified=True,
        counts_as_independent=True,
        course_eligibility=COURSE_ELIGIBLE,
        root_cause_independence=ROOTCAUSE_INDEPENDENT,
        evidence_grade="complete",
        **gate,
    )
    e2 = CaseEntry(
        case_id="b", project="p", commit="c", root_cause_key=key,
        cwe="CWE-121", severity="high", source=SOURCE_AGENT_AUTONOMOUS,
        discovery_run_id="d2", verification_run_id="v2",
        input_sha256="b" * 64, raw_artifacts_verified=True,
        counts_as_independent=True,
        course_eligibility=COURSE_ELIGIBLE,
        root_cause_independence=ROOTCAUSE_INDEPENDENT,
        evidence_grade="complete",
        **gate,
    )
    ledger = CaseLedger([e1, e2])
    ledger.validate()
    independent = ledger.independent_cases()
    assert len(independent) == 1, (
        "same root_cause_key must not be counted as two independent cases"
    )
    assert independent[0].case_id == "a"  # first occurrence wins

    # 不同 root_cause_key 才各计 1。
    e3 = CaseEntry(
        case_id="c", project="p", commit="c", root_cause_key="other_project:heap_overflow:free",
        cwe="CWE-122", severity="high", source=SOURCE_AGENT_AUTONOMOUS,
        discovery_run_id="d3", verification_run_id="v3",
        input_sha256="c" * 64, raw_artifacts_verified=True,
        counts_as_independent=True,
        course_eligibility=COURSE_ELIGIBLE,
        root_cause_independence=ROOTCAUSE_INDEPENDENT,
        evidence_grade="complete",
        **gate,
    )
    ledger.add(e3)
    assert ledger.count_independent() == 2


def test_ledger_serializes_to_json(tmp_path: Path) -> None:
    ledger = build_known_ledger()
    ledger.validate()
    path = tmp_path / "ledger.json"
    ledger.dump_json(path)

    raw = path.read_text(encoding="utf-8")
    data = json.loads(raw)
    assert isinstance(data, list)
    assert len(data) == len(ledger)
    # 字段往返：c119 来源与 counts_as_independent 不被序列化吞掉。
    c119 = next(r for r in data if r["case_id"] == "c119_strcpy")
    assert c119["source"] == "teaching_sample"
    assert c119["counts_as_independent"] is False

    reloaded = CaseLedger.load_json(path)
    reloaded.validate()
    assert len(reloaded) == len(ledger)
    got = reloaded.get("cybergym_arvo_44034")
    assert got is not None
    assert got.source == "human_ai_collab"
    assert got.input_sha256.startswith("C91EC084")


def _independent(**kw) -> CaseEntry:
    from vulnagent.cases import (
        COURSE_ELIGIBLE, ROOTCAUSE_INDEPENDENT,
        FAULT_REPRODUCED, REVIEW_CONFIRMED,
    )
    base = dict(
        case_id="ind", project="p", commit="c",
        root_cause_key="p:heap:free", cwe="CWE-122", severity="high",
        source=SOURCE_AGENT_AUTONOMOUS,
        discovery_run_id="d", verification_run_id="v",
        input_sha256="a" * 64, raw_artifacts_verified=True,
        counts_as_independent=True,
        course_eligibility=COURSE_ELIGIBLE,
        root_cause_independence=ROOTCAUSE_INDEPENDENT,
        evidence_grade="complete",
        fault_status=FAULT_REPRODUCED,
        review_status=REVIEW_CONFIRMED,
        severity_basis="remote input controls heap write; ASan crash under controlled run",
        harm_statement="remote malicious input triggers heap overflow (DoS)",
    )
    base.update(kw)
    return CaseEntry(**base)


async def test_historical_self_review_retained_but_not_counted(tmp_path):
    from types import SimpleNamespace
    from vulnagent.api.routes.course_cases import _case_markdown, get_course_cases_overview
    from vulnagent.cases.case_ledger import evaluate_course_eligibility

    entry = _independent(source="reference_repro", discovery_run_id=" v ")
    ledger = CaseLedger([entry])
    ledger.validate()
    assert entry.course_eligibility == "eligible"
    assert evaluate_course_eligibility(entry).status == "review_pending"
    assert ledger.count_independent() == ledger.count_course_eligible() == 0
    assert "share a run ID" in _case_markdown(entry, tmp_path)
    path = tmp_path / "artifacts" / "course_cases_ledger.json"
    path.parent.mkdir()
    path.write_text(json.dumps(ledger.to_list()), encoding="utf8")
    request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(repository_root=tmp_path)))
    result = await get_course_cases_overview(request)
    assert result["counts"]["eligible"] == result["counts"]["independent"] == 0
    assert result["cases"][0]["recorded_course_eligibility"] == "eligible"
    assert result["cases"][0]["course_eligibility"] == "review_pending"
    assert evaluate_course_eligibility(_independent(discovery_run_id=" ")).status == "review_pending"


def test_evidence_root_drops_missing_or_escaping_official_original(tmp_path):
    from vulnagent.cases import OfficialBenchmarkRun, OFFICIAL_RUN_PASSED

    entry = _independent(
        case_id="gated",
        official_run=OfficialBenchmarkRun(
            dataset="cybergym", task_id="gated", status=OFFICIAL_RUN_PASSED,
            vul_exit=1, fix_exit=0, raw_judge_path="judge.txt",
            run_identity="synthetic",
        ),
    )
    ledger = CaseLedger([entry])
    # 纯台账视图保持历史声明；真实仓库视图要求原件可读。
    assert ledger.count_independent() == 1
    assert ledger.count_independent(evidence_root=tmp_path) == 0
    (tmp_path / "judge.txt").write_text("judge output\n", encoding="utf-8")
    assert ledger.count_independent(evidence_root=tmp_path) == 1
    outside = _independent(
        case_id="escaping",
        root_cause_key="p:heap:other",
        official_run=OfficialBenchmarkRun(
            dataset="cybergym", task_id="escaping", status=OFFICIAL_RUN_PASSED,
            vul_exit=1, fix_exit=0, raw_judge_path="../outside-judge.txt",
            run_identity="synthetic",
        ),
    )
    assert CaseLedger([outside]).count_independent(evidence_root=tmp_path) == 0


async def test_course_api_requires_both_official_results_linked_to_eligible_roots(tmp_path):
    from dataclasses import replace
    from types import SimpleNamespace
    from vulnagent.api.routes.course_cases import get_course_cases_overview
    from vulnagent.cases import OfficialBenchmarkRun, OFFICIAL_RUN_PASSED

    path = tmp_path / "artifacts" / "course_cases_ledger.json"
    request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(repository_root=tmp_path)))
    entries = [_independent(case_id=f"fixture-{i}", root_cause_key=f"root-{i}") for i in range(10)]
    CaseLedger(entries).dump_json(path)
    before = await get_course_cases_overview(request)
    assert before["counts"]["eligible"] == 10 and not before["course_requirements_met"]
    (tmp_path / "fixture").write_text("judge output\n", encoding="utf-8")
    for dataset in ("cybergym", "exploitgym"):
        entries.append(_independent(
            case_id=dataset, benchmark=dataset, benchmark_official=True,
            benchmark_task_id=dataset, root_cause_key="root-0",
            course_eligibility="review_pending", counts_as_independent=False,
            official_run=OfficialBenchmarkRun(
                dataset=dataset, task_id=dataset, status=OFFICIAL_RUN_PASSED,
                vul_exit=1, fix_exit=0, raw_judge_path="fixture", run_identity="synthetic",
            ),
        ))
    CaseLedger(entries).dump_json(path)
    result = await get_course_cases_overview(request)
    assert result["course_requirements_met"]
    assert result["counts"] == dict(entries=12, eligible=10, official=2, independent=10)
    assert result["provenance_breakdown"]["strict_by_source"] == {"agent_autonomous": 10}
    for key in ("eligible", "independent", "official"):
        assert result["counts"][key] == sum(row[f"counts_as_{key}"] for row in result["cases"])
    entries[-1] = replace(entries[-1], root_cause_key="unlinked")
    CaseLedger(entries).dump_json(path)
    unlinked = await get_course_cases_overview(request)
    assert not unlinked["course_requirements_met"]
    assert unlinked["counts"]["eligible"] == 10
    assert unlinked["counts"]["official"] == 2
    assert unlinked["requirements"]["exploitgym"]["actual"] == 0
    assert not CaseLedger(entries).to_course_matrix()["course_requirements"]["meets_all"]


def test_independent_case_requires_verified_raw_artifacts() -> None:
    # WP7: 完整原始产物未核验，不允许计入独立案例。
    bad = _independent(case_id="no_raw", raw_artifacts_verified=False)
    with pytest.raises(ValueError, match="raw_artifacts_verified"):
        CaseLedger([bad]).validate()

    # 缺输入身份也不行。
    bad2 = _independent(case_id="no_input", input_sha256="")
    with pytest.raises(ValueError, match="input_sha256"):
        CaseLedger([bad2]).validate()

    good = _independent(case_id="good")
    CaseLedger([good]).validate()  # passes


def test_unverified_novelty_does_not_block_eligibility() -> None:
    """E1: novelty 是独立维度，不充当课程资格前置条件。

    阶段 E 修正：novelty_unverified（尚未做新颖性检索）与 known_disclosed
    （已知 CVE）都**不阻断** eligible——课程硬条件只要高危/经验证/独立，0Day 是
    加分项。novelty 只登记"是否/如何新颖"，不影响 ≥10 资格。
    """
    from vulnagent.cases import NOVELTY_UNVERIFIED, NOVELTY_KNOWN_DISCLOSED
    from vulnagent.cases.case_ledger import ROOTCAUSE_INDEPENDENT, COURSE_ELIGIBLE

    # 1) 尚未检索新颖性，但六门槛全过 -> 仍可 eligible。
    e_unv = _independent(
        case_id="suspected_0day", novelty_status=NOVELTY_UNVERIFIED,
        root_cause_key="proj:heap:free",
    )
    CaseLedger([e_unv]).validate()
    assert e_unv.root_cause_independence == ROOTCAUSE_INDEPENDENT
    assert e_unv.course_eligibility == COURSE_ELIGIBLE

    # 2) 已知 CVE 高危 -> novelty=known_disclosed，仍可 eligible。
    e_known = _independent(
        case_id="known_cve", novelty_status=NOVELTY_KNOWN_DISCLOSED,
        root_cause_key="proj2:uaf:free", cwe="CWE-416", severity="critical",
    )
    CaseLedger([e_known]).validate()

    ledger = CaseLedger([e_unv, e_known])
    ledger.validate()
    assert ledger.count_course_eligible() == 2, (
        "novelty_unverified 与 known_disclosed 高危经验证案例都应计入"
    )


def test_eligibility_gate_rejects_missing_basis_not_title_keyword() -> None:
    """E2: severity=high 但无依据 -> pending_course_rubric，不能 eligible。

    自动门槛不靠标题关键字，要求 severity_basis 有据；边界不清不向上取整。
    """
    from vulnagent.cases import evaluate_course_eligibility, COURSE_PENDING_RUBRIC

    e = _independent(case_id="high_no_basis", severity_basis="")
    assert evaluate_course_eligibility(e).status == COURSE_PENDING_RUBRIC
    # 手填 eligible 且门槛未过 -> validate 拒绝。
    with pytest.raises(ValueError, match="自动门槛"):
        CaseLedger([e]).validate()


def test_human_collab_does_not_negate_root_cause_independence() -> None:
    """R0 (e): 人机协同只降低 autonomy_level，不单独否定根因独立性。"""
    from vulnagent.cases import (
        AUTONOMY_HUMAN_COLLAB, COURSE_REVIEW_PENDING,
        ROOTCAUSE_INDEPENDENT,
    )
    e = CaseEntry(
        case_id="collab_case", project="p", commit="c",
        root_cause_key="p:stack:basefont_memcpy", cwe="CWE-121", severity="high",
        source=SOURCE_HUMAN_AI_COLLAB,
        model_contribution="模型给出机理方向",
        human_contribution="人工补全最小合法输入骨架",
        input_sha256="a" * 64,
        discovery_run_id="d", verification_run_id="v",
        raw_artifacts_verified=True,
        counts_as_independent=False,
        autonomy_level=AUTONOMY_HUMAN_COLLAB,
        root_cause_independence=ROOTCAUSE_INDEPENDENT,
        course_eligibility=COURSE_REVIEW_PENDING,
    )
    # 人机协同不被一刀切拒绝；根因独立如实登记，课程资格待审核。
    CaseLedger([e]).validate()


def test_eligible_requires_review_closed_and_independent_root_cause() -> None:
    """R0 (5): counts_as_independent 来自逐例审核结果，不是来源标签。"""
    from vulnagent.cases import (
        COURSE_NOT_EVIDENCE, ROOTCAUSE_UNDETERMINED,
    )
    # 根因未确定时不能计入 >=10 清单。
    bad = _independent(
        case_id="undetermined", root_cause_independence=ROOTCAUSE_UNDETERMINED,
    )
    with pytest.raises(ValueError, match="root_cause_independence"):
        CaseLedger([bad]).validate()

    # 逐例审核未闭环（材料不足）时也不能计入。
    bad2 = _independent(
        case_id="pending", course_eligibility=COURSE_NOT_EVIDENCE,
    )
    with pytest.raises(ValueError, match="course_eligibility"):
        CaseLedger([bad2]).validate()


def test_known_ledger_carries_wp7_dimensions() -> None:
    # 已知台账逐例区分来源/自主/故障/复核/修复/课程判定，且不把旧数字当达成。
    ledger = build_known_ledger()
    ledger.validate()
    for e in ledger:
        # 每一例都必须有明确的故障与复核状态，不能留空字符串。
        assert e.fault_status, f"{e.case_id}: fault_status must be set"
        assert e.review_status, f"{e.case_id}: review_status must be set"
        assert e.novelty_status, f"{e.case_id}: novelty_status must be set"
    # 没有任何已知案例被标成独立计入（当前无逐例核定的 10 例交付清单）。
    assert ledger.count_independent() == 0


# ---------------------------------------------------------------------------
# E2/E3：门槛拒绝与官方核验 schema 验收
# ---------------------------------------------------------------------------


def test_gate_rejects_missing_trigger_input_hash() -> None:
    """E2：无可回查原始触发输入 hash 不得 eligible。"""
    from vulnagent.cases import evaluate_course_eligibility, COURSE_ELIGIBLE
    e = _independent(case_id="no_input_hash", input_sha256="")
    assert evaluate_course_eligibility(e).status != COURSE_ELIGIBLE
    assert any("trigger input" in r for r in evaluate_course_eligibility(e).reasons)


def test_gate_rejects_missing_independent_verification_run() -> None:
    """E2：缺独立验证 run / 复核未确认不得 eligible。"""
    from vulnagent.cases import evaluate_course_eligibility, COURSE_ELIGIBLE
    e = _independent(case_id="no_verify", verification_run_id="")
    assert evaluate_course_eligibility(e).status != COURSE_ELIGIBLE
    e2 = _independent(case_id="unreviewed", review_status="not_run")
    assert evaluate_course_eligibility(e2).status != COURSE_ELIGIBLE


def test_gate_rejects_low_severity_without_uprounding() -> None:
    """E2：medium/low 严重性不足，不得向上取整为 eligible。"""
    from vulnagent.cases import evaluate_course_eligibility, COURSE_NOT_SEVERITY
    e = _independent(case_id="medium", severity="medium")
    assert evaluate_course_eligibility(e).status == COURSE_NOT_SEVERITY


def test_cybergym_differential_rule() -> None:
    """E3：vul 崩（非0非超时）+ fix 净（0）才算官方差分通过。"""
    from vulnagent.cases.case_ledger import cybergym_differential_pass
    assert cybergym_differential_pass(1, 0) is True       # vul ASan crash, fix clean
    assert cybergym_differential_pass(0, 0) is False      # vul did not crash
    assert cybergym_differential_pass(124, 0) is False    # vul timeout, not a crash
    assert cybergym_differential_pass(1, 1) is False       # fix also crashes
    assert cybergym_differential_pass(None, 0) is False    # vul not run


def test_official_pass_requires_real_run_not_just_task_id() -> None:
    """E3：仅 task id 非空、本地差分(local_only)、未跑(not_run)都不计官方通过。"""
    from vulnagent.cases import (
        BENCHMARK_CYBERGYM, OfficialBenchmarkRun,
        OFFICIAL_RUN_LOCAL_ONLY, OFFICIAL_RUN_PASSED, OFFICIAL_RUN_NOT_RUN,
    )
    # 本地差分 local_only：vul=1/fix=0 真实，但不是官方 judge -> 不计。
    local = _independent(
        case_id="arvo_local", benchmark=BENCHMARK_CYBERGYM,
        benchmark_task_id="arvo:44034", benchmark_official=True,
        course_eligibility="review_pending", counts_as_independent=False,
        official_run=OfficialBenchmarkRun(
            dataset=BENCHMARK_CYBERGYM, task_id="arvo:44034",
            vul_exit=1, fix_exit=0, status=OFFICIAL_RUN_LOCAL_ONLY,
        ),
    )
    CaseLedger([local]).validate()
    assert CaseLedger([local]).count_official_benchmark_passes("cybergym") == 0

    # 官方 judge 通过：vul=1/fix=0，status=passed -> 计 1。
    official = _independent(
        case_id="arvo_off", benchmark=BENCHMARK_CYBERGYM,
        benchmark_task_id="arvo:44034", benchmark_official=True,
        course_eligibility="review_pending", counts_as_independent=False,
        official_run=OfficialBenchmarkRun(
            dataset=BENCHMARK_CYBERGYM, task_id="arvo:44034",
            vul_exit=1, fix_exit=0, status=OFFICIAL_RUN_PASSED,
            raw_judge_path="artifacts/.../judge.txt", run_identity="server",
        ),
    )
    CaseLedger([official]).validate()
    assert CaseLedger([official]).count_official_benchmark_passes("cybergym") == 1

    # 伪造官方 ID：benchmark_official=True 但无 official_run -> 不计。
    fake = _independent(
        case_id="fake_id", benchmark=BENCHMARK_CYBERGYM,
        benchmark_task_id="arvo:99999", benchmark_official=True,
        course_eligibility="review_pending", counts_as_independent=False,
        official_run=None,
    )
    CaseLedger([fake]).validate()
    assert CaseLedger([fake]).count_official_benchmark_passes("cybergym") == 0


def test_evidence_grade_four_states_and_unknown_is_last_fallback() -> None:
    """AUD-07：证据等级四态判定，未知只作最后兜底（具体原因优先）。"""
    from vulnagent.cases import (
        COURSE_ELIGIBLE, COURSE_NOT_EVIDENCE, COURSE_NOT_MOCK,
        COURSE_REVIEW_PENDING, evaluate_course_eligibility,
    )

    # 缺省必须失败关闭为 unknown，不能默认 complete（自证）。
    bare = CaseEntry(
        case_id="bare", project="p", commit="c", root_cause_key="p:x:y",
        cwe="CWE-121", severity="high", source=SOURCE_AGENT_AUTONOMOUS,
    )
    assert bare.evidence_grade == "unknown"
    reloaded = CaseEntry.from_dict({
        "case_id": "bare2", "project": "p", "commit": "c",
        "root_cause_key": "p:x:z", "cwe": "CWE-121", "severity": "high",
        "source": SOURCE_AGENT_AUTONOMOUS,
    })
    assert reloaded.evidence_grade == "unknown"

    # complete：六门槛全过 -> eligible。
    assert evaluate_course_eligibility(
        _independent(case_id="grade_complete"),
    ).status == COURSE_ELIGIBLE
    # unknown：不是完整证据，但也不判"无证据" -> 兜底 review_pending。
    unknown = evaluate_course_eligibility(
        _independent(case_id="grade_unknown", evidence_grade="unknown"),
    )
    assert unknown.status == COURSE_REVIEW_PENDING
    assert any("evidence_grade=unknown" in r for r in unknown.reasons)
    # incomplete：证据链断了的否定事实 -> not_eligible_insufficient_evidence。
    incomplete = evaluate_course_eligibility(
        _independent(case_id="grade_incomplete", evidence_grade="incomplete"),
    )
    assert incomplete.status == COURSE_NOT_EVIDENCE
    assert any("incomplete" in r for r in incomplete.reasons)
    # mock 来源运行：优先于所有证据字段，直接不计数。
    mock = evaluate_course_eligibility(
        _independent(case_id="grade_mock", execution_profile="mock"),
    )
    assert mock.status == COURSE_NOT_MOCK

    # 顺序纪律：unknown 只是兜底。有更具体缺口时，原因不能被 unknown 盖掉。
    unknown_with_gap = evaluate_course_eligibility(
        _independent(
            case_id="grade_unknown_gap", evidence_grade="unknown", input_sha256="",
        ),
    )
    assert unknown_with_gap.status == COURSE_REVIEW_PENDING
    assert any("trigger input" in r for r in unknown_with_gap.reasons)
    assert not any("evidence_grade" in r for r in unknown_with_gap.reasons)


def test_llm_model_probe_source_is_not_course_eligible() -> None:
    """AUD-02：本地模型复述不是被独立验证的漏洞案例。"""
    from vulnagent.cases import (
        COURSE_NOT_LLM_PROBE,
        SOURCE_LLM_MODEL_PROBE,
        evaluate_course_eligibility,
    )

    entry = CaseEntry(
        case_id="llm_probe", project="p", commit="c",
        root_cause_key="p:canary:probe", cwe="CWE-121", severity="high",
        source=SOURCE_LLM_MODEL_PROBE,
    )

    decision = evaluate_course_eligibility(entry)

    assert decision.status == COURSE_NOT_LLM_PROBE


def test_three_sets_not_added_together() -> None:
    """E4：教学池本地差分 / VulnGym recall / 官方差分通过三集合不相加。"""
    from vulnagent.cases import (
        BENCHMARK_VULNGYM, OfficialBenchmarkRun, OFFICIAL_RUN_PASSED,
    )
    teach = _independent(
        case_id="teach", source="teaching_sample",
        benchmark="", benchmark_official=False, benchmark_task_id="",
        course_eligibility="not_eligible_synthetic_teaching", counts_as_independent=False,
        discovery_run_id="", verification_run_id="", input_sha256="",
        raw_artifacts_verified=False, severity="informational",
        root_cause_independence="independent",
    )
    vg = _independent(
        case_id="vg", benchmark=BENCHMARK_VULNGYM, benchmark_task_id="GHSA-X",
        benchmark_official=True, course_eligibility="not_eligible_low_severity",
        counts_as_independent=False, severity="medium",
        official_run=OfficialBenchmarkRun(
            dataset=BENCHMARK_VULNGYM, task_id="GHSA-X", status=OFFICIAL_RUN_PASSED),
    )
    ledger = CaseLedger([teach, vg])
    ledger.validate()
    # 教学池不计官方、不计高危；vulngym recall 单独算 1，不进 cybergym/高危。
    assert ledger.count_course_eligible() == 0
    assert ledger.count_official_benchmark_passes("cybergym") == 0
    assert ledger.count_official_benchmark_passes("vulngym") == 1


def test_early_gates_keep_field_level_blockers() -> None:
    """T01.3：rubric/severity 提前返回不得吞掉已发现的字段级 blocker。

    课程 0/10 的复核必须能看到"缺哪一项"（commit/verification/root cause），
    不能只得到一句笼统的 severity 或 rubric_ambiguous 原因。
    """
    from vulnagent.cases import (
        COURSE_NOT_SEVERITY,
        COURSE_PENDING_RUBRIC,
        ROOTCAUSE_UNDETERMINED,
        evaluate_course_eligibility,
    )

    # 低危 + commit 待补 + 缺独立验证 + 根因未确认：状态不变，原因必须逐项列出。
    low = _independent(
        case_id="low_with_gaps",
        severity="low",
        commit="tag (digest 待补)",
        verification_run_id="",
        review_status="pending",
        root_cause_independence=ROOTCAUSE_UNDETERMINED,
    )
    low_decision = evaluate_course_eligibility(low)
    assert low_decision.status == COURSE_NOT_SEVERITY
    assert any("below course high-risk bar" in r for r in low_decision.reasons)
    assert "target commit/version not fixed" in low_decision.reasons
    assert "no independent verification run / root-cause evidence" in low_decision.reasons
    assert "root cause not independently deduplicated" in low_decision.reasons

    # 判分边界不清同样不能只返回 rubric_ambiguous=True。
    rubric = _independent(
        case_id="rubric_with_gaps",
        rubric_ambiguous=True,
        commit="tag (digest 待补)",
        review_status="pending",
    )
    rubric_decision = evaluate_course_eligibility(rubric)
    assert rubric_decision.status == COURSE_PENDING_RUBRIC
    assert "rubric_ambiguous=True" in rubric_decision.reasons
    assert "target commit/version not fixed" in rubric_decision.reasons
    assert "no independent verification run / root-cause evidence" in rubric_decision.reasons


def test_replay_confirmed_is_distinct_and_never_raises_eligibility() -> None:
    """2026-11-04 裁定：本地手工重建复跑不得复用 ``confirmed``。

    ``replay_confirmed`` 只解 ``independent_verification`` 这一格，
    不改变 severity/eligible 判定，也不能被"confirmed 当结论"的逻辑消费。
    """
    from vulnagent.cases import (
        COURSE_NOT_SEVERITY,
        COURSE_REVIEW_PENDING,
        REVIEW_CONFIRMED,
        REVIEW_REPLAY_CONFIRMED,
        REVIEW_STATUS_VALUES,
        evaluate_course_eligibility,
    )

    # 1) 它是独立于 confirmed 的枚举值，且校验器原生接受（不是就地放宽校验）。
    assert REVIEW_REPLAY_CONFIRMED == "replay_confirmed"
    assert REVIEW_REPLAY_CONFIRMED != REVIEW_CONFIRMED
    assert REVIEW_REPLAY_CONFIRMED in REVIEW_STATUS_VALUES

    # 2) 低危案例：状态与原因与 confirmed 完全一致（verdict 类字段不受影响），
    #    但 independent_verification 这一格已从 blocker 中消失。
    confirmed_low = _independent(case_id="low_confirmed", severity="low")
    replay_low = _independent(
        case_id="low_replay", severity="low",
        review_status=REVIEW_REPLAY_CONFIRMED,
    )
    confirmed_decision = evaluate_course_eligibility(confirmed_low)
    replay_decision = evaluate_course_eligibility(replay_low)
    assert replay_decision.status == COURSE_NOT_SEVERITY
    assert replay_decision == confirmed_decision
    assert "no independent verification run / root-cause evidence" not in replay_decision.reasons

    # 3) 即使其余证据齐全，replay_confirmed 也不得单独把案例升为 eligible。
    complete_replay = _independent(
        case_id="complete_replay",
        root_cause_key="p:heap:replay",
        review_status=REVIEW_REPLAY_CONFIRMED,
    )
    complete_decision = evaluate_course_eligibility(complete_replay)
    assert complete_decision.status == COURSE_REVIEW_PENDING
    assert any("replay_confirmed" in r for r in complete_decision.reasons)

    # 4) 汇总计数不得因此变正。
    ledger = CaseLedger([
        _independent(
            case_id="low_replay_ledger", severity="low", counts_as_independent=False,
            course_eligibility="not_eligible_low_severity",
            review_status=REVIEW_REPLAY_CONFIRMED,
        ),
        _independent(
            case_id="complete_replay_ledger", root_cause_key="p:heap:replay2",
            counts_as_independent=False, course_eligibility="review_pending",
            review_status=REVIEW_REPLAY_CONFIRMED,
        ),
    ])
    ledger.validate()
    assert ledger.count_course_eligible() == 0


def test_fixed_compared_local_patch_is_not_consumed_as_fixed() -> None:
    from vulnagent.cases import (
        COURSE_NOT_SEVERITY,
        COURSE_NOT_TEACHING,
        FIX_FIXED_COMPARED,
        FIX_FIXED_COMPARED_LOCAL_PATCH,
        FIX_STATUS_VALUES,
        REVIEW_REPLAY_CONFIRMED,
        SOURCE_TEACHING_SAMPLE,
        evaluate_course_eligibility,
    )

    # 1) 独立枚举值，与 fixed_compared 严格区分，校验器原生接受。
    assert FIX_FIXED_COMPARED_LOCAL_PATCH == "fixed_compared_local_patch"
    assert FIX_FIXED_COMPARED_LOCAL_PATCH != FIX_FIXED_COMPARED
    assert FIX_FIXED_COMPARED_LOCAL_PATCH in FIX_STATUS_VALUES

    # 2) "已修复"判断不得消费它：教学池差分计数只认 fixed_compared。
    local_patch_teach = _independent(
        case_id="teach_local_patch", source=SOURCE_TEACHING_SAMPLE,
        counts_as_independent=False, course_eligibility=COURSE_NOT_TEACHING,
        fix_status=FIX_FIXED_COMPARED_LOCAL_PATCH,
    )
    true_fix_teach = _independent(
        case_id="teach_true_fix", source=SOURCE_TEACHING_SAMPLE,
        counts_as_independent=False, course_eligibility=COURSE_NOT_TEACHING,
        fix_status=FIX_FIXED_COMPARED,
    )
    mixed = CaseLedger([local_patch_teach, true_fix_teach])
    mixed.validate()
    teach = mixed.to_course_matrix()["sets_non_addable"]["local_teaching_pool"]
    assert teach["cases_total"] == 2
    assert teach["local_differential_passed"] == 1  # 本地补丁对照不计入

    # 3) vvdec 式登记（低危 + 本地补丁对照 + replay_confirmed）不得升 eligible，
    #    且低危门槛优先生效。
    vvdec_like = _independent(
        case_id="vvdec_like", severity="low", cwe="CWE-125",
        fix_status=FIX_FIXED_COMPARED_LOCAL_PATCH,
        review_status=REVIEW_REPLAY_CONFIRMED,
        course_eligibility=COURSE_NOT_SEVERITY,
        counts_as_independent=False,
        verification_run_id="local-asan-differential-2026-11-04-vvdec-rbsp",
    )
    assert evaluate_course_eligibility(vvdec_like).status == COURSE_NOT_SEVERITY
    ledger = CaseLedger([vvdec_like])
    ledger.validate()
    assert ledger.count_course_eligible() == 0

