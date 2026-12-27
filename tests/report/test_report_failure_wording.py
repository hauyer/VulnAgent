"""W7 P0-5: the report headline must distinguish a real zero-candidate run from
an analysis that never ran (build/env/admission failure), from an all-rejected
task, and from a task with pending/uncertain candidates.

The state is read back from the research.discovery stage Evidence that
discovery already persisted -- the report never recomputes fuzz results.
"""
import pytest

from vulnagent.contracts import (
    Evidence,
    EvidenceType,
    ReportRequest,
    Target,
    TargetType,
    Task,
    VerificationResult,
    VulnerabilityCandidate,
    VulnerabilityStatus,
)
from vulnagent.report.generator import MockReportGenerator


def _task() -> Task:
    return Task(
        task_id="task-w7",
        target=Target(target_id="t", path="src/", target_type=TargetType.SOURCE),
    )


def _stage_ev(stage: str, status: str, **data) -> Evidence:
    return Evidence(
        evidence_id=f"ev-run1-{stage}",
        task_id="task-w7",
        evidence_type=EvidenceType.TOOL_RESULT,
        source="research.discovery",
        description=f"Research {stage}: {status}",
        data={"run_id": "run1", "status": status, **data},
        reliability=0.8,
        created_by="research.discovery",
    )


def _finding(vid: str, status: VulnerabilityStatus) -> VulnerabilityCandidate:
    return VulnerabilityCandidate(
        vulnerability_id=vid,
        task_id="task-w7",
        target_id="t",
        title="x",
        vulnerability_type="fuzz_crash",
        description="d",
        source_agent="research.discovery",
        confidence=0.5,
    )


@pytest.mark.asyncio
async def test_zero_candidate_after_real_execution_is_not_called_safe() -> None:
    ev = [_stage_ev("episodes", "executed", round_count=4)]
    report = await MockReportGenerator().generate(
        ReportRequest(task=_task(), findings=[], evidence=ev)
    )
    risk = report.content["risk_summary"]
    assert risk["execution_state"] == "executed"
    assert risk["conclusion"] == "no_candidate_executed"
    assert "未发现可确认漏洞" in risk["headline"]
    # Must NOT claim the target is safe / all verified.
    assert "均已" not in risk["headline"]
    assert "安全" not in risk["headline"].replace("不等同于证明目标安全", "")


@pytest.mark.asyncio
async def test_build_failure_zero_candidate_says_analysis_inconclusive() -> None:
    ev = [_stage_ev("build", "failed", verdict="build_failed", reason="gate rejected")]
    report = await MockReportGenerator().generate(
        ReportRequest(task=_task(), findings=[], evidence=ev)
    )
    risk = report.content["risk_summary"]
    assert risk["execution_state"] == "build_failed"
    assert risk["conclusion"] == "analysis_blocked"
    assert "未能得出结论" in risk["headline"]
    assert "目标构建未通过" in risk["headline"]
    assert "均已由验证排除" not in risk["headline"]


@pytest.mark.asyncio
async def test_admission_blocked_zero_candidate_says_blocked() -> None:
    ev = [_stage_ev("admission", "blocked", reason="explicit local dynamic authorization required")]
    report = await MockReportGenerator().generate(
        ReportRequest(task=_task(), findings=[], evidence=ev)
    )
    risk = report.content["risk_summary"]
    assert risk["execution_state"] == "blocked"
    assert risk["conclusion"] == "analysis_blocked"
    assert "目标准入被拒绝" in risk["headline"]


@pytest.mark.asyncio
async def test_env_failure_zero_candidate_is_inconclusive_not_safe() -> None:
    ev = [_stage_ev("build", "failed", verdict="env_failure", reason="docker unavailable")]
    report = await MockReportGenerator().generate(
        ReportRequest(task=_task(), findings=[], evidence=ev)
    )
    risk = report.content["risk_summary"]
    assert risk["execution_state"] == "env_failure"
    assert "执行环境异常" in risk["headline"]


@pytest.mark.asyncio
async def test_all_rejected_candidates_say_independently_excluded() -> None:
    v = VulnerabilityCandidate(
        vulnerability_id="c1", task_id="task-w7", target_id="t", title="x",
        vulnerability_type="fuzz_crash", description="d", source_agent="a", confidence=0.5,
    )
    ver = [VerificationResult(
        vulnerability_id="c1", task_id="task-w7", status=VulnerabilityStatus.REJECTED,
        confidence=0.9, rationale="noise", evidence_ids=[],
    )]
    report = await MockReportGenerator().generate(
        ReportRequest(task=_task(), findings=[v], verifications=ver)
    )
    risk = report.content["risk_summary"]
    assert risk["conclusion"] == "all_rejected"
    assert "均经独立复核排除" in risk["headline"]


@pytest.mark.asyncio
async def test_pending_candidate_is_not_written_as_excluded() -> None:
    f = _finding("c1", VulnerabilityStatus.CANDIDATE)  # no verification -> pending
    report = await MockReportGenerator().generate(
        ReportRequest(task=_task(), findings=[f])
    )
    risk = report.content["risk_summary"]
    assert risk["conclusion"] == "has_actionable"
    assert "待复核" in risk["headline"]
    assert "均经独立复核排除" not in risk["headline"]


@pytest.mark.asyncio
async def test_evidence_completeness_flag_is_honest() -> None:
    f = _finding("c1", VulnerabilityStatus.CONFIRMED)
    f.evidence_ids = ["missing-ev"]
    report = await MockReportGenerator().generate(
        ReportRequest(task=_task(), findings=[f], evidence=[])
    )
    lim = report.content["limitations"]
    assert lim["evidence_complete"] is False
    assert lim["missing_evidence_ids"] == ["missing-ev"]


@pytest.mark.asyncio
async def test_longhaul_stop_code_wins_over_turn_loop_no_signal() -> None:
    """A merge violation is not "no productive signal": the measured longhaul
    stop code recorded on the same turn_decision evidence is the fact."""
    ev = [_stage_ev(
        "turn_decision", "stopped",
        stopped_reason="no_signal",
        longhaul_stop_reason="merge_invariant_violated",
    )]
    report = await MockReportGenerator().generate(
        ReportRequest(task=_task(), findings=[], evidence=ev)
    )
    risk = report.content["risk_summary"]
    assert risk["termination_reason"] == "merge_invariant_violated"
    assert "不变量" in risk["headline"]
    assert "未观察到新增覆盖信号" not in risk["headline"]


@pytest.mark.asyncio
async def test_plan_exhausted_is_reported_as_plan_end_not_completed() -> None:
    """Plan exhaustion is its own code; it must not fall through to
    ``completed`` or to the turn loop's generic budget stop."""
    ev = [_stage_ev(
        "turn_decision", "stopped",
        stopped_reason="budget_exhausted",
        longhaul_stop_reason="chunk_plan_exhausted",
    )]
    report = await MockReportGenerator().generate(
        ReportRequest(task=_task(), findings=[], evidence=ev)
    )
    risk = report.content["risk_summary"]
    assert risk["termination_reason"] == "chunk_plan_exhausted"
    assert "按计划" in risk["headline"]
    assert risk["conclusion"] != "completed"
