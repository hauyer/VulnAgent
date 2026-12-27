"""FuzzAgent translates prior candidates into structured guidance."""

from pathlib import Path
from datetime import datetime, timedelta, timezone

import pytest

from vulnagent.agents.fuzz_agent import FuzzAgent
from vulnagent.contracts import (
    AnalysisContext,
    Evidence,
    EvidenceType,
    FuzzRequest,
    FuzzResult,
    Target,
    TargetType,
    Task,
    VulnerabilityCandidate,
)


class CapturingEngine:
    def __init__(self) -> None:
        self.request: FuzzRequest | None = None

    async def run(self, request: FuzzRequest) -> FuzzResult:
        self.request = request
        return FuzzResult(task_id=request.task_id, target_id=request.target_id)


@pytest.mark.asyncio
async def test_agent_forwards_only_structured_bounded_risk_hints(
    tmp_path: Path,
) -> None:
    task = Task(
        task_id="guided-task",
        target=Target(
            target_id="target",
            path=str(tmp_path / "target.py"),
            target_type=TargetType.SOURCE,
            metadata={"fuzz_authorized": True},
        ),
    )
    finding = VulnerabilityCandidate(
        vulnerability_id="finding-1",
        task_id=task.task_id,
        title="Dynamic execution",
        vulnerability_type="dynamic_code_execution",
        cwe_id="CWE-95",
        description="candidate",
        target_id=task.target.target_id,
        source_agent="source_audit",
        confidence=0.8,
        metadata={"sink": "eval", "snippet": "must not be forwarded"},
    )
    engine = CapturingEngine()

    await FuzzAgent(engine).run(
        task,
        AnalysisContext(task=task, findings=[finding]),
    )

    assert engine.request is not None
    assert engine.request.metadata["risk_hints"] == [
        {
            "vulnerability_type": "dynamic_code_execution",
            "cwe_id": "CWE-95",
            "sink": "eval",
            "confidence": 0.8,
        }
    ]
    assert engine.request.metadata["guidance_source_finding_ids"] == ["finding-1"]
    assert "snippet" not in engine.request.metadata["risk_hints"][0]


@pytest.mark.asyncio
async def test_agent_forwards_explicit_callsite_input_constraints(tmp_path: Path) -> None:
    target_constraints = {
        "cs-target": "json_field=data; capacity=8; length_unit=utf8_bytes",
    }
    task = Task(
        task_id="constraint-task",
        target=Target(
            target_id="target", path=str(tmp_path / "target.py"),
            target_type=TargetType.SOURCE,
            metadata={"fuzz_authorized": True,
                      "target_input_constraints": target_constraints},
        ),
    )
    context_constraints = {
        "cs-from-analysis":
            "json_field=payload; capacity=16; length_unit=utf8_bytes",
    }
    context = AnalysisContext(
        task=task,
        metadata={"target_input_constraints": context_constraints},
    )
    engine = CapturingEngine()

    await FuzzAgent(engine).run(task, context)

    assert engine.request is not None
    assert engine.request.metadata["target_input_constraints"] == context_constraints


@pytest.mark.asyncio
async def test_agent_reuses_task_run_id_and_clamps_rounds_to_remaining_budget(
    tmp_path: Path,
) -> None:
    task = Task(
        task_id="budgeted-task",
        target=Target(
            target_id="target", path=str(tmp_path / "target.c"),
            target_type=TargetType.PROJECT,
            metadata={
                "fuzz_authorized": True,
                "time_budget_seconds": 120,
                "rounds": [60, 60],
            },
        ),
    )
    started_at = datetime.now(timezone.utc) - timedelta(seconds=1)
    deadline_at = started_at + timedelta(seconds=31)
    context = AnalysisContext(
        task=task,
        metadata={
            "task_execution": {
                "schema": "task-execution/2",
                "task_id": task.task_id,
                "run_id": "a" * 20,
                "budget_source": "time_budget_seconds",
                "requested_budget_seconds": 120,
                "started_at": started_at.isoformat(),
                "deadline_at": deadline_at.isoformat(),
            },
        },
    )
    engine = CapturingEngine()

    await FuzzAgent(engine).run(task, context)

    assert engine.request is not None
    assert engine.request.metadata["task_run_id"] == "a" * 20
    assert 1 <= engine.request.time_budget_seconds <= 30
    assert sum(engine.request.metadata["rounds"]) <= engine.request.time_budget_seconds
    assert context.metadata["task_budget"]["run_id"] == "a" * 20
    assert context.metadata["task_budget"]["requested_budget_seconds"] == 120
    assert context.metadata["task_budget"]["task_id"] == task.task_id
    assert engine.request.metadata["task_execution"] == {
        "schema": "task-execution/2",
        "task_id": task.task_id,
        "run_id": "a" * 20,
        "budget_source": "time_budget_seconds",
        "requested_budget_seconds": 120,
        "preparation_budget_seconds": None,
        "started_at": started_at.isoformat(),
        "deadline_at": deadline_at.isoformat(),
    }


@pytest.mark.asyncio
async def test_agent_does_not_start_fuzz_when_task_deadline_is_exhausted(
    tmp_path: Path,
) -> None:
    task = Task(
        task_id="expired-budget-task",
        target=Target(
            target_id="target", path=str(tmp_path / "target.c"),
            target_type=TargetType.PROJECT,
            metadata={"fuzz_authorized": True, "time_budget_seconds": 60},
        ),
    )
    started_at = datetime.now(timezone.utc) - timedelta(seconds=2)
    deadline_at = started_at + timedelta(seconds=1)
    context = AnalysisContext(
        task=task,
        metadata={
            "task_execution": {
                "schema": "task-execution/2",
                "task_id": task.task_id,
                "run_id": "b" * 20,
                "budget_source": "time_budget_seconds",
                "requested_budget_seconds": 60,
                "started_at": started_at.isoformat(),
                "deadline_at": deadline_at.isoformat(),
            },
        },
    )
    engine = CapturingEngine()

    result = await FuzzAgent(engine).run(task, context)

    assert engine.request is None
    assert result.success is False
    assert result.messages[0].payload["metadata"]["reason"] == "task_budget_exhausted_before_fuzz"
    assert context.metadata["task_budget"]["status"] == "exhausted"


@pytest.mark.parametrize(
    ("run_id", "deadline_at", "expected_problem"),
    [
        ("not-a-stable-run-id", None, "invalid_task_run_id"),
        ("c" * 20, "2030-01-01T00:00:00", "invalid_task_deadline"),
    ],
)
@pytest.mark.asyncio
async def test_agent_fails_closed_on_malformed_task_execution_identity(
    tmp_path: Path,
    run_id: str,
    deadline_at: str | None,
    expected_problem: str,
) -> None:
    task = Task(
        task_id="malformed-execution-identity",
        target=Target(
            target_id="target", path=str(tmp_path / "target.c"),
            target_type=TargetType.PROJECT,
            metadata={"fuzz_authorized": True, "time_budget_seconds": 60},
        ),
    )
    execution = {"run_id": run_id, "budget_source": "time_budget_seconds"}
    if deadline_at is not None:
        execution["deadline_at"] = deadline_at
    context = AnalysisContext(task=task, metadata={"task_execution": execution})
    engine = CapturingEngine()

    result = await FuzzAgent(engine).run(task, context)

    assert engine.request is None
    assert result.success is False
    assert context.metadata["task_budget"]["problem"] == expected_problem
    assert result.messages[0].payload["metadata"]["reason"] == expected_problem


@pytest.mark.asyncio
async def test_agent_rejects_malformed_crash_descriptor_without_dropping_valid_one(
    tmp_path: Path,
) -> None:
    class DescriptorEngine:
        async def run(self, request: FuzzRequest) -> FuzzResult:
            crash = Evidence(
                evidence_id="crash-log-1", task_id=request.task_id,
                evidence_type=EvidenceType.CRASH_LOG, source="test-runner",
                description="synthetic crash log", reliability=0.9,
                created_by="test",
            )
            return FuzzResult(
                task_id=request.task_id, target_id=request.target_id,
                executed=True, crashes=2, evidence=[crash],
                metadata={"crash_candidates": [
                    {
                        "evidence_ids": ["crash-log-1"],
                        "location": "not-a-location-object",
                        "metadata": {},
                    },
                    {
                        "vulnerability_id": "non-json-metadata",
                        "evidence_ids": ["crash-log-1"],
                        "location": {},
                        "metadata": {"adapter_value": object()},
                    },
                    {
                        "vulnerability_id": "valid-crash",
                        "title": "Valid synthetic crash",
                        "evidence_ids": ["crash-log-1"],
                        "location": {"file_path": "src/parser.c", "line_start": 9},
                        "metadata": {"root_cause_key": "parser:copy"},
                    },
                    {
                        "vulnerability_id": "valid-crash",
                        "title": "Conflicting duplicate identity",
                        "evidence_ids": ["crash-log-1"],
                        "location": {"file_path": "src/other.c", "line_start": 4},
                        "metadata": {},
                    },
                ], "private_adapter_state": object()},
            )

    task = Task(
        task_id="descriptor-task",
        target=Target(
            target_id="descriptor-target", path=str(tmp_path / "target.c"),
            target_type=TargetType.SOURCE,
            metadata={"fuzz_authorized": True},
        ),
    )

    result = await FuzzAgent(DescriptorEngine()).run(
        task, AnalysisContext(task=task),
    )

    assert [finding.vulnerability_id for finding in result.findings] == [
        "valid-crash",
    ]
    valid_finding = result.findings[0]
    assert valid_finding.evidence_ids == ["crash-log-1"]
    assert "crash-log-1" in {item.evidence_id for item in result.evidence}
    adapter_evidence = next(
        item for item in result.evidence
        if item.source == "fuzz_candidate_adapter"
    )
    assert adapter_evidence.data["rejected_count"] == 3
    assert adapter_evidence.data["errors"] == [
        {"descriptor_index": 0, "reason": "location_not_object"},
        {"descriptor_index": 1, "reason": "metadata_not_json_serializable"},
        {"descriptor_index": 3, "reason": "duplicate_vulnerability_id"},
    ]
    assert "not-a-location-object" not in str(adapter_evidence.data)
    assert "crash_candidates" not in result.messages[0].payload["metadata"]
    assert result.messages[0].payload["metadata"][
        "serialization_omitted_field_count"] == 1
    assert adapter_evidence.evidence_id in result.messages[0].evidence_ids


@pytest.mark.asyncio
async def test_agent_bounds_crash_descriptor_expansion(tmp_path: Path) -> None:
    class LargeDescriptorEngine:
        async def run(self, request: FuzzRequest) -> FuzzResult:
            crash = Evidence(
                evidence_id="crash-log-large", task_id=request.task_id,
                evidence_type=EvidenceType.CRASH_LOG, source="test-runner",
                description="synthetic crash log", reliability=0.9,
                created_by="test",
            )
            descriptors = [{
                "vulnerability_id": f"candidate-{index}",
                "evidence_ids": ["crash-log-large"],
                "location": {"file_path": f"src/file-{index}.c"},
            } for index in range(300)]
            return FuzzResult(
                task_id=request.task_id, target_id=request.target_id,
                executed=True, crashes=300, evidence=[crash],
                metadata={"crash_candidates": descriptors},
            )

    task = Task(
        task_id="bounded-descriptor-task",
        target=Target(
            target_id="bounded-descriptor-target",
            path=str(tmp_path / "target.c"), target_type=TargetType.SOURCE,
            metadata={"fuzz_authorized": True},
        ),
    )

    result = await FuzzAgent(LargeDescriptorEngine()).run(
        task, AnalysisContext(task=task),
    )

    assert len(result.findings) == 256
    adapter_evidence = next(
        item for item in result.evidence
        if item.source == "fuzz_candidate_adapter"
    )
    assert adapter_evidence.data["rejected_count"] == 44
    assert adapter_evidence.data["truncated_count"] == 44
    assert adapter_evidence.data["errors"] == [{
        "descriptor_index": 256,
        "reason": "descriptor_limit_reached",
        "truncated_count": 44,
    }]
