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
    # 两个 entry 同 root_cause_key（同一故障的两个输入/两次运行），
    # 即使都标 counts_as_independent=True，也只能算 1 个独立案例。
    key = "same_project:stack_overflow:parse_buf"
    e1 = CaseEntry(
        case_id="a", project="p", commit="c", root_cause_key=key,
        cwe="CWE-121", severity="high", source=SOURCE_AGENT_AUTONOMOUS,
        discovery_run_id="d1", verification_run_id="v1",
        counts_as_independent=True,
    )
    e2 = CaseEntry(
        case_id="b", project="p", commit="c", root_cause_key=key,
        cwe="CWE-121", severity="high", source=SOURCE_AGENT_AUTONOMOUS,
        discovery_run_id="d2", verification_run_id="v2",
        counts_as_independent=True,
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
        counts_as_independent=True,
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
