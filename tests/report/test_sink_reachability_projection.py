"""AUD-12 T6: the report projects sink reachability as an independent block."""

from __future__ import annotations

from vulnagent.contracts import (
    Evidence,
    EvidenceType,
    ReportRequest,
    Target,
    TargetType,
    Task,
    TaskStatus,
)
from vulnagent.report.generator import MockReportGenerator


def _task() -> Task:
    return Task(
        task_id="task-reach",
        target=Target(
            target_id="target-1", path="fixture.c", target_type=TargetType.SOURCE,
        ),
        status=TaskStatus.COMPLETED,
        metadata={"execution_profile": "research"},
    )


def _reachability_evidence() -> Evidence:
    return Evidence(
        evidence_id="ev-run-reachability",
        task_id="task-reach",
        evidence_type=EvidenceType.TOOL_RESULT,
        source="research.discovery",
        description="reachability",
        data={
            "stage": "reachability",
            "status": "classified",
            "reachable_sinks": ["strcpy", "free"],
            "unknown_sinks": ["sprintf", "gets"],
            "truncated": False,
            "reason": "",
            "entry_count": 1,
            "sink_count": 4,
            "unattributed_callsites": 2,
            "scope": "function_level_static_only",
            "index_digest": "digest-123",
        },
        reliability=0.5,
        created_by="test",
    )


def _improvement_evidence() -> Evidence:
    return Evidence(
        evidence_id="ev-run-harness_coverage_improvement",
        task_id="task-reach",
        evidence_type=EvidenceType.TOOL_RESULT,
        source="research.discovery",
        description="harness_coverage_improvement",
        data={
            "stage": "harness_coverage_improvement",
            "reachable_unobserved_sinks": ["strcpy"],
            "reachable_unobserved_count": 1,
        },
        reliability=0.5,
        created_by="test",
    )


async def test_sink_reachability_is_unavailable_without_evidence() -> None:
    report = await MockReportGenerator().generate(
        ReportRequest(task=_task(), findings=[])
    )
    assert report.content["sink_reachability"] == {
        "status": "unavailable",
        "reason": "no reachability evidence in shared context",
    }


async def test_sink_reachability_projects_evidence_counts_verbatim() -> None:
    report = await MockReportGenerator().generate(
        ReportRequest(
            task=_task(),
            findings=[],
            evidence=[_reachability_evidence(), _improvement_evidence()],
        )
    )
    block = report.content["sink_reachability"]
    assert block["status"] == "classified"
    assert block["reachable_count"] == 2
    assert block["unknown_count"] == 2
    assert block["truncated"] is False
    assert block["unattributed_callsites"] == 2
    assert block["scope"] == "function_level_static_only"
    assert block["index_digest"] == "digest-123"
    assert block["reachable_unobserved_count"] == 1

    # The independent key never replaces the existing coverage projection.
    assert "coverage" in report.content
