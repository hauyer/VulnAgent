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
    e1 = CaseEntry(
        case_id="a", project="p", commit="c", root_cause_key=key,
        cwe="CWE-121", severity="high", source=SOURCE_AGENT_AUTONOMOUS,
        discovery_run_id="d1", verification_run_id="v1",
        input_sha256="a" * 64, raw_artifacts_verified=True,
        counts_as_independent=True,
        course_eligibility=COURSE_ELIGIBLE,
        root_cause_independence=ROOTCAUSE_INDEPENDENT,
    )
    e2 = CaseEntry(
        case_id="b", project="p", commit="c", root_cause_key=key,
        cwe="CWE-121", severity="high", source=SOURCE_AGENT_AUTONOMOUS,
        discovery_run_id="d2", verification_run_id="v2",
        input_sha256="b" * 64, raw_artifacts_verified=True,
        counts_as_independent=True,
        course_eligibility=COURSE_ELIGIBLE,
        root_cause_independence=ROOTCAUSE_INDEPENDENT,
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
    )
    base.update(kw)
    return CaseEntry(**base)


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


def test_unverified_novelty_blocks_eligibility_but_not_root_cause_independence() -> None:
    """R0: 快速检索未见 CVE != 已证 0day。

    新口径（维度正交）：新颖性未知 (novelty_unverified) 不能把逐例审核闭环为
    eligible（0day 主张未外部核实），但它**不否定根因独立性**——根因独立
    是事实维度，与"是否已外部核实新颖性"无关。
    """
    from vulnagent.cases import (
        NOVELTY_UNVERIFIED, COURSE_REVIEW_PENDING, ROOTCAUSE_INDEPENDENT,
    )
    # 1) 新颖性未知 + 逐例审核挂起：根因仍可标为 independent，validate 通过。
    lead = _independent(
        case_id="claimed_0day", novelty_status=NOVELTY_UNVERIFIED,
        counts_as_independent=False, course_eligibility=COURSE_REVIEW_PENDING,
    )
    CaseLedger([lead]).validate()
    assert lead.root_cause_independence == ROOTCAUSE_INDEPENDENT

    # 2) 新颖性未知却试图把课程资格闭环为 eligible -> 拒绝。
    bad = _independent(case_id="claimed_0day_eligible", novelty_status=NOVELTY_UNVERIFIED)
    with pytest.raises(ValueError, match="novelty_unverified"):
        CaseLedger([bad]).validate()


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
