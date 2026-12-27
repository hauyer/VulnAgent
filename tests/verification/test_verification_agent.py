"""Unit tests for P7 VerificationAgent (verification boundary)."""

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from vulnagent.agents import VerificationAgent
from vulnagent.contracts import (
    AgentMessage,
    AgentMessageType,
    AnalysisContext,
    Evidence,
    EvidenceType,
    Target,
    TargetType,
    Task,
    VerificationContext,
    VerificationResult,
    VulnerabilityCandidate,
    VulnerabilityLocation,
    VulnerabilityStatus,
)
from vulnagent.agent_runtime.verification_recovery import (
    VERIFICATION_RESULT_CHECKPOINT_SOURCE,
    candidate_set_sha256,
    restore_verification_agent_result,
)
from vulnagent.core.checkpoint import validate_in_progress_verification_checkpoint
from vulnagent.utils.task_progress import bind_task_progress_recorder


def make_candidate(
    vulnerability_id: str,
    *,
    location: VulnerabilityLocation | None = None,
    evidence_ids: list[str] | None = None,
    metadata: dict | None = None,
    test_surface: bool = True,
) -> VulnerabilityCandidate:
    merged_metadata = dict(metadata or {})
    if test_surface:
        merged_metadata.setdefault(
            "test_surface", {"entry": "unit-test-harness"},
        )
    return VulnerabilityCandidate(
        vulnerability_id=vulnerability_id,
        task_id="task-1",
        title="Potential command injection",
        vulnerability_type="command_injection",
        description="User input may reach an unsafe sink.",
        target_id="target-1",
        location=location or VulnerabilityLocation(file_path="a.c", function_name="parse", line_start=1, line_end=2),
        source_agent="source_audit",
        source_type="source",
        confidence=0.6,
        severity="HIGH",
        evidence_ids=evidence_ids or [],
        metadata=merged_metadata,
    )


def make_evidence(evidence_id: str) -> Evidence:
    return Evidence(
        evidence_id=evidence_id,
        task_id="task-1",
        evidence_type=EvidenceType.SOURCE_LOCATION,
        source="source_audit",
        description="discovery evidence",
        reliability=0.6,
        created_by="source_audit",
    )


def make_task() -> Task:
    return Task(task_id="task-1", target=Target(target_id="target-1", path="proj", target_type=TargetType.SOURCE))


class RecordingVerifier:
    """Injected verifier that records every candidate it is asked to verify."""

    def __init__(self, status: VulnerabilityStatus = VulnerabilityStatus.UNCERTAIN, *, request_additional: bool = False) -> None:
        self.status = status
        self.request_additional = request_additional
        self.called_ids: list[str] = []

    async def verify(self, candidate: VulnerabilityCandidate, context: VerificationContext) -> VerificationResult:
        self.called_ids.append(candidate.vulnerability_id)
        return VerificationResult(
            vulnerability_id=candidate.vulnerability_id,
            task_id=candidate.task_id,
            status=self.status,
            confidence=candidate.confidence,
            rationale="independent mock verification",
            evidence_ids=[item.evidence_id for item in context.evidence],
            metadata={"request_additional_analysis": self.request_additional},
        )


async def test_verification_agent_canonicalizes_duplicates_before_verifying() -> None:
    task = make_task()
    evidence = [make_evidence("e1"), make_evidence("e2")]
    v1 = make_candidate(
        "v1", evidence_ids=["e1"],
        metadata={"root_cause_key": "parse::heap-read::frame-a"},
    )
    v2 = make_candidate(
        "v2", evidence_ids=["e2"],
        metadata={"root_cause_key": "parse::heap-read::frame-a"},
    )  # explicit same root cause as v1
    v3 = make_candidate(
        "v3",
        location=VulnerabilityLocation(
            file_path="b.c", function_name="send", line_start=9, line_end=12),
        evidence_ids=["e1"],
        metadata={"root_cause_key": "parse::heap-read::frame-a"},
    )
    v4 = make_candidate(
        "v4", evidence_ids=["e2"],
        metadata={"root_cause_key": "parse::heap-write::frame-a"},
    )  # same location/type, distinct mechanism must stay independent
    verifier = RecordingVerifier()
    agent = VerificationAgent(verifier)
    result = await agent.run(
        task, AnalysisContext(task=task, findings=[v1, v2, v3, v4], evidence=evidence))

    # The merged duplicate is not independently verified; evidence is fused onto the
    # canonical candidate and the merged id stays traceable.
    assert verifier.called_ids == ["v1", "v3", "v4"]
    assert [item.vulnerability_id for item in result.findings] == ["v1", "v3", "v4"]
    assert [item.vulnerability_id for item in result.verifications] == ["v1", "v3", "v4"]

    canonical = next(item for item in result.findings if item.vulnerability_id == "v1")
    assert {"e1", "e2"}.issubset(canonical.evidence_ids)  # evidence fused
    assert canonical.metadata["duplicate_ids"] == ["v2"]  # traceable
    assert result.messages[0].payload.get("merged") == 1


async def test_verification_agent_seals_completed_result_for_receipt_only_recovery() -> None:
    task = make_task()
    input_evidence = make_evidence("e1")
    candidate = make_candidate("v1", evidence_ids=[input_evidence.evidence_id])
    request = AgentMessage(
        message_id="request-verification-1",
        task_id=task.task_id,
        sender="supervisor",
        receiver="verification",
        message_type=AgentMessageType.REQUEST_VERIFICATION,
    )
    context = AnalysisContext(
        task=task,
        messages=[request],
        findings=[candidate],
        evidence=[input_evidence],
        metadata={"task_execution": {"run_id": "d" * 20}},
    )
    verifier = RecordingVerifier()
    persisted: list[Evidence] = []
    with bind_task_progress_recorder(persisted.append):
        result = await VerificationAgent(verifier).run(task, context)

    receipts = [
        item for item in persisted
        if item.source == VERIFICATION_RESULT_CHECKPOINT_SOURCE
    ]
    assert len(receipts) == 1
    assert result.evidence[-1].evidence_id == receipts[0].evidence_id
    assert verifier.called_ids == ["v1"]
    evidence_by_id = {
        item.evidence_id: item
        for item in [input_evidence, *persisted]
        if item.evidence_id != receipts[0].evidence_id
    }

    restored = restore_verification_agent_result(
        receipts[0],
        task_id=task.task_id,
        target_id=task.target.target_id,
        run_id="d" * 20,
        request_id=request.message_id,
        input_findings=[candidate],
        evidence_by_id=evidence_by_id,
    )

    assert restored.findings[0].status is VulnerabilityStatus.UNCERTAIN
    assert restored.verifications[0].vulnerability_id == "v1"
    assert verifier.called_ids == ["v1"]

    tampered = receipts[0].model_copy(deep=True)
    tampered.data["result_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="payload_digest_mismatch"):
        restore_verification_agent_result(
            tampered,
            task_id=task.task_id,
            target_id=task.target.target_id,
            run_id="d" * 20,
            request_id=request.message_id,
            input_findings=[candidate],
            evidence_by_id=evidence_by_id,
        )
    changed_input_evidence = input_evidence.model_copy(
        update={"description": "changed after Verification"},
    )
    changed_evidence_by_id = dict(evidence_by_id)
    changed_evidence_by_id[input_evidence.evidence_id] = changed_input_evidence
    with pytest.raises(ValueError, match="referenced_evidence_digest_mismatch"):
        restore_verification_agent_result(
            receipts[0],
            task_id=task.task_id,
            target_id=task.target.target_id,
            run_id="d" * 20,
            request_id=request.message_id,
            input_findings=[candidate],
            evidence_by_id=changed_evidence_by_id,
        )


def test_verification_result_receipt_rejects_changed_candidate_snapshot() -> None:
    task = make_task()
    candidate = make_candidate("v1", evidence_ids=["e1"])
    changed = candidate.model_copy(update={"title": "different input"})
    receipt = Evidence(
        evidence_id="receipt",
        task_id=task.task_id,
        evidence_type=EvidenceType.TOOL_RESULT,
        source=VERIFICATION_RESULT_CHECKPOINT_SOURCE,
        description="receipt",
        reliability=1.0,
        created_by="verification",
        data={
            "schema": "verification-agent-result-checkpoint/1",
            "stage": "verification_result_checkpoint",
            "status": "available",
            "task_id": task.task_id,
            "target_id": task.target.target_id,
            "run_id": "d" * 20,
            "request_id": "request-v",
            "input_candidate_sha256": candidate_set_sha256([candidate]),
            "result_sha256": "0" * 64,
            "result_payload": {},
        },
    )

    with pytest.raises(ValueError, match="identity_or_input_mismatch"):
        restore_verification_agent_result(
            receipt,
            task_id=task.task_id,
            target_id=task.target.target_id,
            run_id="d" * 20,
            request_id="request-v",
            input_findings=[changed],
            evidence_by_id={},
        )


def test_in_progress_verification_cursor_requires_unexecuted_active_route() -> None:
    runtime = SimpleNamespace(_agents={
        "planner": SimpleNamespace(name="planner"),
        "fuzz": SimpleNamespace(name="fuzz"),
        "verification": SimpleNamespace(name="verification"),
    })
    checkpoint = {
        "schema": "agent-runtime-stage/1",
        "task_id": "task-1",
        "phase": "in_progress",
        "route": "verification",
        "current_agent": "fuzz",
        "step_count": 2,
        "route_history": ["planner", "fuzz"],
        "completed_agents": ["planner", "fuzz"],
        "pending_actions": [],
        "runtime_metadata": {},
    }

    assert validate_in_progress_verification_checkpoint(
        checkpoint, task_id="task-1", runtime=runtime,
    ) == []
    checkpoint["route_history"].append("verification")
    checkpoint["current_agent"] = "verification"
    checkpoint["step_count"] = 3
    assert "runtime_checkpoint_verification_already_executed" in (
        validate_in_progress_verification_checkpoint(
            checkpoint, task_id="task-1", runtime=runtime,
        )
    )


async def test_verification_agent_applies_only_final_status() -> None:
    task = make_task()
    verifier = RecordingVerifier(VulnerabilityStatus.REJECTED)
    agent = VerificationAgent(verifier)
    result = await agent.run(task, AnalysisContext(task=task, findings=[make_candidate("v1")]))

    assert result.findings[0].status is VulnerabilityStatus.REJECTED
    assert result.verifications[0].status is VulnerabilityStatus.REJECTED
    assert all(item.status.value in {"confirmed", "rejected", "uncertain"} for item in result.findings)


async def test_verification_agent_does_not_start_after_task_deadline() -> None:
    task = make_task()
    verifier = RecordingVerifier()
    context = AnalysisContext(
        task=task,
        findings=[make_candidate("v1")],
        metadata={
            "verification_reserve_ms": 30_000,
            "task_execution": {
                "run_id": "d" * 20,
                "deadline_at": (
                    datetime.now(timezone.utc) - timedelta(seconds=1)
                ).isoformat(),
            },
        },
    )

    result = await VerificationAgent(verifier).run(task, context)

    assert verifier.called_ids == []
    assert result.verifications[0].status is VulnerabilityStatus.UNCERTAIN
    assert result.verifications[0].metadata["verification_deferred"] is True
    assert result.verifications[0].metadata["verification_budget_remaining_ms"] == 0


def test_recovered_verification_reserve_must_match_its_audit_record() -> None:
    task = make_task()
    context = AnalysisContext(
        task=task,
        metadata={
            "verification_reserve_ms": 10_000,
            "verification_budget_recovery": {
                "schema": "verification-budget-recovery/1",
                "computed_at": datetime.now(timezone.utc).isoformat(),
                "recorded_reserve_ms": 20_000,
                "applied_reserve_ms": 5_000,
                "status": "adjusted",
            },
        },
    )

    assert VerificationAgent._initial_reserve_ms(context) == 0


def test_verification_reserve_rejects_non_integer_metadata() -> None:
    task = make_task()
    for invalid in (True, 5_000.5, "5000", -1):
        context = AnalysisContext(
            task=task,
            metadata={"verification_reserve_ms": invalid},
        )
        assert VerificationAgent._initial_reserve_ms(context) == 0


async def test_verification_agent_creates_per_finding_verification_evidence() -> None:
    task = make_task()
    agent = VerificationAgent(RecordingVerifier())
    result = await agent.run(task, AnalysisContext(task=task, findings=[make_candidate("v1")]))

    verification_evidence = [item for item in result.evidence if item.evidence_type is EvidenceType.VERIFICATION_RESULT]
    assert len(verification_evidence) == 1
    # The verdict evidence id is attached to the finding it documents.
    assert result.findings[0].evidence_ids[-1] == verification_evidence[0].evidence_id
    # The verdict evidence records the rationale for traceability.
    assert verification_evidence[0].data["status"] == "uncertain"
    assert verification_evidence[0].data["rationale"]


async def test_verification_agent_does_not_mutate_input_candidates() -> None:
    task = make_task()
    original = make_candidate("v1")
    context = AnalysisContext(task=task, findings=[original])
    agent = VerificationAgent(RecordingVerifier(VulnerabilityStatus.CONFIRMED))
    await agent.run(task, context)

    assert original.status is VulnerabilityStatus.CANDIDATE
    assert original.evidence_ids == []


async def test_verification_agent_propagates_additional_analysis_request() -> None:
    task = make_task()
    verifier = RecordingVerifier(VulnerabilityStatus.UNCERTAIN, request_additional=True)
    agent = VerificationAgent(verifier)
    result = await agent.run(task, AnalysisContext(task=task, findings=[make_candidate("v1")]))

    assert result.messages[0].payload.get("request_additional_analysis") is True
