"""Stage-D acceptance: the Orchestrator freezes task terminal state and the
embedded reports from ONE place.

Success / stage-level execution failure / abnormal exception exit must all
re-render the embedded report against the now-terminal context, so a failed or
aborted task can no longer keep an embedded ``risk_summary`` / conclusion that
still reads "completed".  Proven through the real injected report finalizer over
a fake runtime and in-memory ports (no external model / target / container).
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any

import pytest

from vulnagent.agent_runtime import AgentRoute
from vulnagent.contracts import (
    ReportResult,
    Task,
    TaskStatus,
    Target,
    TargetType,
)
from vulnagent.core.orchestrator import Orchestrator
from vulnagent.core.task_manager import InMemoryTaskManager
from vulnagent.evidence.store import InMemoryEvidenceStore
from vulnagent.report.generator import finalize_reports_for_terminal


def _target() -> Target:
    return Target(target_id="t", path="fixture", target_type=TargetType.SOURCE)


def _stale_report(task: Task) -> ReportResult:
    # A report snapshot written mid-pipeline (while the task was still
    # REPORTING) that falsely claims a healthy completion.
    return ReportResult(
        task_id=task.task_id,
        content={
            "task": task.model_dump(mode="json"),
            "risk_summary": {
                "conclusion": "has_actionable",
                "headline": "本次分析已顺利完成。",
            },
        },
    )


@dataclass
class FakeOutcome:
    termination_reason: str = "ok"
    step_limit_reached: bool = False
    execution_failed: bool = False
    state: dict[str, Any] = field(default_factory=dict)


class FakeRuntime:
    def __init__(self, outcome: FakeOutcome | None = None, exc: Exception | None = None):
        self._outcome = outcome or FakeOutcome()
        self._exc = exc

    async def run(self, task, context, on_route=None):
        if on_route is not None:
            on_route(AgentRoute.REPORT)  # PROFILING -> REPORTING
        context.reports.append(_stale_report(context.task))
        if self._exc is not None:
            raise self._exc
        return self._outcome


def _build(runtime: FakeRuntime) -> tuple[InMemoryTaskManager, Orchestrator]:
    manager = InMemoryTaskManager()
    orch = Orchestrator(
        manager,
        InMemoryEvidenceStore(),
        runtime,
        report_finalizer=finalize_reports_for_terminal,
    )
    return manager, orch


@pytest.mark.asyncio
async def test_success_path_finalises_completed_and_rerenders_report() -> None:
    manager, orch = _build(FakeRuntime(FakeOutcome(execution_failed=False)))
    task = manager.create_task(_target())

    context = await orch.run(task.task_id)

    assert context.task.status is TaskStatus.COMPLETED
    assert context.metadata["terminal_state"] == "completed"
    stored = manager.get_task(task.task_id)
    assert stored.status is TaskStatus.COMPLETED
    # Report was re-rendered against the completed task (no stale failure word).
    rs = context.reports[0].content["risk_summary"]
    assert rs["conclusion"] != "task_failed"
    assert context.reports[0].content["task"]["status"] == "completed"
    # AUD-07: a completed task with a resolvable evidence chain is graded
    # ``complete`` and the profile-less Orchestrator is NOT judged mock.
    assert context.task.metadata["evidence_grade"] == "complete"
    assert manager.get_task(task.task_id).metadata["evidence_grade"] == "complete"
    assert "execution_profile" not in manager.get_task(task.task_id).metadata
    assert context.reports[0].content["mock"] is False


@pytest.mark.asyncio
async def test_incomplete_evidence_chain_grades_task_incomplete() -> None:
    """AUD-07: a report whose chain is broken must grade the task incomplete."""

    def incomplete_finalizer(context) -> None:
        finalize_reports_for_terminal(context)
        for report in context.reports:
            limitations = dict(report.content.get("limitations") or {})
            limitations["evidence_complete"] = False
            report.content["limitations"] = limitations

    manager = InMemoryTaskManager()
    orch = Orchestrator(
        manager, InMemoryEvidenceStore(), FakeRuntime(),
        report_finalizer=incomplete_finalizer,
    )
    task = manager.create_task(_target())

    context = await orch.run(task.task_id)

    assert context.task.status is TaskStatus.COMPLETED
    assert context.task.metadata["evidence_grade"] == "incomplete"
    assert manager.get_task(task.task_id).metadata["evidence_grade"] == "incomplete"


@pytest.mark.asyncio
async def test_failed_task_does_not_write_evidence_grade() -> None:
    """AUD-07: the failed branch leaves evidence_grade absent (import -> unknown)."""
    manager, orch = _build(FakeRuntime(FakeOutcome(
        termination_reason="build_failed", execution_failed=True)))
    task = manager.create_task(_target())

    await orch.run(task.task_id)

    assert "evidence_grade" not in manager.get_task(task.task_id).metadata


@pytest.mark.asyncio
async def test_execution_profile_bound_before_identity_and_metadata_preserved() -> None:
    """AUD-10: profile is persisted before the identity hash and merged, not replaced."""
    from vulnagent.core.checkpoint import build_checkpoint_identity

    manager = InMemoryTaskManager()
    orch = Orchestrator(
        manager, InMemoryEvidenceStore(), FakeRuntime(),
        report_finalizer=finalize_reports_for_terminal,
        execution_profile="mock",
    )
    task = manager.create_task(
        _target(),
        metadata={"course_task": {"case_id": "x"}, "fuzz_authorized": False},
    )

    context = await orch.run(task.task_id)

    stored = manager.get_task(task.task_id)
    assert stored.metadata["execution_profile"] == "mock"
    # update_task merges: existing metadata keys survive the profile write.
    assert stored.metadata["course_task"] == {"case_id": "x"}
    assert stored.metadata["fuzz_authorized"] is False
    assert context.reports[0].content["mock"] is True

    # Resume smoke: the persisted key is bookkeeping, so a recomputation of the
    # same task must stay identical and dropping it must not change the spec.
    first = build_checkpoint_identity(stored, orch.runtime, execution_identity=None)
    again = build_checkpoint_identity(
        manager.get_task(task.task_id), orch.runtime, execution_identity=None,
    )
    assert first["task_spec_hash"] == again["task_spec_hash"]
    without_profile = stored.model_copy(deep=True)
    without_profile.metadata.pop("execution_profile")
    # AUD-05: execution_profile is a post-binding assembly label rather than an
    # execution-contract input; a real profile change still surfaces through the
    # runtime/agent component fingerprints.  Original assertion expected the
    # label inside task_spec_hash, which made the API's post-run metadata writes
    # unresumable; expectation changed to the fact-aligned one.
    assert (
        build_checkpoint_identity(without_profile, orch.runtime, execution_identity=None)["task_spec_hash"]
        == first["task_spec_hash"]
    )


@pytest.mark.asyncio
async def test_stage_failure_path_finalises_failed_and_rerenders_report() -> None:
    manager, orch = _build(FakeRuntime(FakeOutcome(
        termination_reason="build_failed", execution_failed=True)))
    task = manager.create_task(_target())

    context = await orch.run(task.task_id)

    assert context.task.status is TaskStatus.FAILED
    assert context.metadata["terminal_state"] == "failed"
    stored = manager.get_task(task.task_id)
    assert stored.status is TaskStatus.FAILED
    # The stale "本次分析已顺利完成" must have been overwritten by the
    # terminal re-render.
    rs = context.reports[0].content["risk_summary"]
    assert rs["conclusion"] == "task_failed"
    assert "失败" in rs["headline"]
    assert context.reports[0].content["task"]["status"] == "failed"


@pytest.mark.asyncio
async def test_abnormal_exception_path_finalises_failed_without_unbound_state() -> None:
    manager, orch = _build(FakeRuntime(exc=RuntimeError("boom in supervisor")))
    task = manager.create_task(_target())

    with pytest.raises(RuntimeError, match="boom in supervisor"):
        await orch.run(task.task_id)

    context = orch.get_context(task.task_id)
    assert context is not None
    assert context.task.status is TaskStatus.FAILED
    assert context.metadata["terminal_state"] == "failed"
    # Deterministic termination reason even on the exception path.
    assert "unhandled_exception" in context.metadata["termination"]["termination_reason"]
    # Report must be re-rendered to the failed terminal state.
    rs = context.reports[0].content["risk_summary"]
    assert rs["conclusion"] == "task_failed"
    assert context.reports[0].content["task"]["status"] == "failed"
    assert not orch.is_running(task.task_id)


@pytest.mark.asyncio
async def test_cancelled_task_is_finalised_failed_and_report_is_refreshed() -> None:
    class BlockingRuntime(FakeRuntime):
        async def run(self, task, context, on_route=None):
            if on_route is not None:
                on_route(AgentRoute.REPORT)
            context.reports.append(_stale_report(context.task))
            await asyncio.Event().wait()

    manager, orch = _build(BlockingRuntime())
    task = manager.create_task(_target())
    run_task = asyncio.create_task(orch.run(task.task_id))
    await asyncio.sleep(0)
    run_task.cancel()

    with pytest.raises(asyncio.CancelledError):
        await run_task

    context = orch.get_context(task.task_id)
    assert context is not None
    assert context.task.status is TaskStatus.FAILED
    assert context.metadata["terminal_state"] == "failed"
    assert context.metadata["termination"]["termination_reason"] == "cancelled"
    assert manager.get_task(task.task_id).status is TaskStatus.FAILED
    assert context.reports[0].content["task"]["status"] == "failed"
    assert not orch.is_running(task.task_id)


@pytest.mark.asyncio
async def test_finalizer_failure_does_not_mask_terminal_task_state() -> None:
    manager = InMemoryTaskManager()

    def broken_finalizer(context):
        raise RuntimeError("report renderer blew up")

    orch = Orchestrator(
        manager, InMemoryEvidenceStore(),
        FakeRuntime(FakeOutcome(termination_reason="build_failed", execution_failed=True)),
        report_finalizer=broken_finalizer,
    )
    task = manager.create_task(_target())

    context = await orch.run(task.task_id)

    # Terminal task state still persisted despite finalizer blowing up.
    assert context.task.status is TaskStatus.FAILED
    stored = manager.get_task(task.task_id)
    assert stored.status is TaskStatus.FAILED
