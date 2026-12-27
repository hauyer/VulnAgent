"""W2: 授权/控制依赖分析器的自研样本测试。

样本源码位于 benchmarks/course_authz_samples/（labels.json 仅供测试与实验
评估使用，绝不进入 Agent 可见提示或 discover 工作区）。
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from vulnagent.analyzers.source.audit import AuthorizationAnalyzer
from vulnagent.analyzers.source.parser import SourceProjectParser
from vulnagent.contracts import ProjectInput

SAMPLES_ROOT = (
    Path(__file__).resolve().parents[2] / "benchmarks" / "course_authz_samples"
)
LABELS = json.loads((SAMPLES_ROOT / "labels.json").read_text(encoding="utf-8"))["samples"]


def _run(sample_dir: Path):
    async def coroutine():
        parsed = await SourceProjectParser().analyze(
            ProjectInput(
                task_id="test-authz",
                target_id=sample_dir.name,
                project_path=str(sample_dir),
            )
        )
        analyzer = AuthorizationAnalyzer()
        controls = await analyzer.analyze_control(parsed)
        candidates = [item for item in controls if item.positive]
        return controls, candidates

    return asyncio.run(coroutine())


@pytest.mark.parametrize("sample", sorted(p.name for p in SAMPLES_ROOT.glob("s*")))
def test_sample_matches_label(sample: str) -> None:
    label = LABELS[sample]
    controls, candidates = _run(SAMPLES_ROOT / sample)
    assert len(candidates) == label["expect_candidates"], (
        f"{sample}: expected {label['expect_candidates']} positive candidates, "
        f"got {len(candidates)}"
    )
    for candidate in candidates:
        assert candidate.positive
        assert candidate.authz_verdict.value == label["authz_verdict"]


def test_s01_entry_and_critical_locations() -> None:
    _, candidates = _run(SAMPLES_ROOT / "s01_shutdown_no_auth")
    candidate = candidates[0]
    entry = candidate.entry_point
    assert entry["symbol"] == "MyHandler.do_GET"
    assert candidate.op_symbol == "os._exit"
    assert candidate.rule.category == "process_termination"
    # 候选必须携带课程格式的入口与操作定位（W1 导出依赖它们），并且正例
    # 候选必须可通过 PythonSourceAuditor 合并为 VulnerabilityCandidate
    assert entry["line"] >= 1
    assert candidate.op_line >= 1


def test_s02_effective_authz_blocks_candidate() -> None:
    controls, candidates = _run(SAMPLES_ROOT / "s02_auth_guard_before")
    assert candidates == []
    assert all(item.authz_verdict.value == "effective" for item in controls)


def test_s04_check_order_distinguishes_handlers() -> None:
    _, candidates = _run(SAMPLES_ROOT / "s04_check_order")
    assert len(candidates) == 1
    assert candidates[0].entry_point["symbol"] == "BadHandler.do_POST"
    assert candidates[0].authz_verdict.value == "ineffective"


def test_s05_mode_switch_recorded_as_uncertainty_not_authz() -> None:
    _, candidates = _run(SAMPLES_ROOT / "s05_mode_switch_vs_auth")
    assert len(candidates) == 1
    candidate = candidates[0]
    assert candidate.authz_verdict.value == "unknown"
    assert any("runtime-mode" in note for note in candidate.uncertainties)


def test_s07_helper_indirect_points_at_real_operation_line() -> None:
    label = LABELS["s07_helper_indirect"]
    _, candidates = _run(SAMPLES_ROOT / "s07_helper_indirect")
    assert len(candidates) == 1
    assert candidates[0].op_line == label["critical_line"]
    assert candidates[0].entry_point["symbol"] == "MyHandler.do_GET"


def test_s08_same_name_safe_no_false_positive() -> None:
    _, candidates = _run(SAMPLES_ROOT / "s08_same_name_safe")
    assert candidates == []


def test_s09_unknown_registration_no_fabricated_candidate() -> None:
    _, candidates = _run(SAMPLES_ROOT / "s09_unknown_registration")
    assert candidates == []


def test_analyze_returns_candidate_contract() -> None:
    """正例候选必须走统一 VulnerabilityCandidate 契约（含证据挂接所需的
    location 与 metadata 字段）。"""
    from vulnagent.analyzers.source.audit import AuthorizationAnalyzer
    from vulnagent.contracts import VulnerabilityCandidate

    async def coroutine():
        parsed = await SourceProjectParser().analyze(
            ProjectInput(
                task_id="test-authz",
                target_id="s01",
                project_path=str(SAMPLES_ROOT / "s01_shutdown_no_auth"),
            )
        )
        return await AuthorizationAnalyzer().analyze(parsed)

    candidates = asyncio.run(coroutine())
    assert len(candidates) == 1
    assert isinstance(candidates[0], VulnerabilityCandidate)
    location = candidates[0].location
    assert location is not None
    assert location.file_path == "app.py"
    assert location.line_start == 13
