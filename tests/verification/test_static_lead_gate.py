"""R4 acceptance tests: static leads cannot reach CONFIRMED without a surface."""

from __future__ import annotations

from vulnagent.agents import VerificationAgent
from vulnagent.contracts import (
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


def make_task() -> Task:
    return Task(
        task_id="task-1",
        target=Target(
            target_id="target-1", path="proj", target_type=TargetType.SOURCE,
        ),
    )


def make_evidence(evidence_id: str, evidence_type: EvidenceType) -> Evidence:
    return Evidence(
        evidence_id=evidence_id,
        task_id="task-1",
        evidence_type=evidence_type,
        source="source_audit",
        description="discovery evidence",
        reliability=0.6,
        created_by="source_audit",
    )


def make_candidate(
    *,
    location: VulnerabilityLocation | None,
    metadata: dict | None = None,
    source_type: str = "source",
    evidence_ids: list[str] | None = None,
) -> VulnerabilityCandidate:
    return VulnerabilityCandidate(
        vulnerability_id="v1",
        task_id="task-1",
        title="Potential command injection",
        vulnerability_type="command_injection",
        description="User input may reach an unsafe sink.",
        target_id="target-1",
        location=location,
        source_agent="source_audit",
        source_type=source_type,
        confidence=0.9,
        severity="HIGH",
        evidence_ids=evidence_ids or [],
        metadata=metadata or {},
    )


class RecordingVerifier:
    def __init__(self, status: VulnerabilityStatus) -> None:
        self.status = status
        self.called_ids: list[str] = []

    async def verify(
        self, candidate: VulnerabilityCandidate, context: VerificationContext,
    ) -> VerificationResult:
        self.called_ids.append(candidate.vulnerability_id)
        return VerificationResult(
            vulnerability_id=candidate.vulnerability_id,
            task_id=candidate.task_id,
            status=self.status,
            confidence=0.99,
            rationale="mock verifier says confirmed",
            evidence_ids=[item.evidence_id for item in context.evidence],
            metadata={},
        )


def _location() -> VulnerabilityLocation:
    return VulnerabilityLocation(
        file_path="a.c", function_name="parse", line_start=42, line_end=44,
    )


async def test_static_lead_without_surface_cannot_be_confirmed() -> None:
    task = make_task()
    evidence = [
        make_evidence("e1", EvidenceType.SOURCE_LOCATION),
        make_evidence("e2", EvidenceType.DATA_FLOW),
    ]
    candidate = make_candidate(
        location=_location(), evidence_ids=["e1", "e2"],
    )
    verifier = RecordingVerifier(VulnerabilityStatus.CONFIRMED)

    result = await VerificationAgent(verifier).run(
        task,
        AnalysisContext(task=task, findings=[candidate], evidence=evidence),
    )

    assert verifier.called_ids == []
    assert result.findings[0].status is VulnerabilityStatus.UNCERTAIN
    verdict = result.verifications[0]
    assert verdict.status is VulnerabilityStatus.UNCERTAIN
    assert verdict.metadata["static_lead_gate"] == "blocked"
    assert verdict.metadata["missing_test_surface"] == ["missing_test_surface"]
    assert "missing_test_surface" in verdict.metadata["missing_static_lead_fields"]


async def test_static_lead_without_concrete_location_is_blocked() -> None:
    task = make_task()
    candidate = make_candidate(location=None)
    verifier = RecordingVerifier(VulnerabilityStatus.CONFIRMED)

    result = await VerificationAgent(verifier).run(
        task, AnalysisContext(task=task, findings=[candidate]),
    )

    assert verifier.called_ids == []
    assert result.verifications[0].status is VulnerabilityStatus.UNCERTAIN
    missing = result.verifications[0].metadata["missing_static_lead_fields"]
    assert "location_file" in missing
    assert "location_line" in missing


async def test_static_lead_with_replay_context_reaches_verifier() -> None:
    task = make_task()
    candidate = make_candidate(
        location=_location(),
        metadata={
            "replay_context": {
                "input_path": "/tmp/poc.bin",
                "vuln_sources": ["a.c"],
            },
        },
    )
    verifier = RecordingVerifier(VulnerabilityStatus.CONFIRMED)

    result = await VerificationAgent(verifier).run(
        task, AnalysisContext(task=task, findings=[candidate]),
    )

    assert verifier.called_ids == ["v1"]
    assert result.verifications[0].status is VulnerabilityStatus.CONFIRMED


async def test_dynamic_candidate_with_runtime_evidence_bypasses_gate() -> None:
    task = make_task()
    evidence = [make_evidence("crash", EvidenceType.CRASH_LOG)]
    candidate = make_candidate(
        location=_location(),
        source_type="dynamic",
        evidence_ids=["crash"],
    )
    verifier = RecordingVerifier(VulnerabilityStatus.CONFIRMED)

    result = await VerificationAgent(verifier).run(
        task,
        AnalysisContext(task=task, findings=[candidate], evidence=evidence),
    )

    assert verifier.called_ids == ["v1"]
    assert result.verifications[0].status is VulnerabilityStatus.CONFIRMED


async def test_sentinel_harness_state_is_not_a_test_surface() -> None:
    task = make_task()
    candidate = make_candidate(
        location=_location(),
        metadata={
            "input_recipe": {"format": "raw"},
            "harness_executes": "unavailable",
        },
    )
    verifier = RecordingVerifier(VulnerabilityStatus.CONFIRMED)

    result = await VerificationAgent(verifier).run(
        task, AnalysisContext(task=task, findings=[candidate]),
    )

    assert verifier.called_ids == []
    assert result.verifications[0].status is VulnerabilityStatus.UNCERTAIN
    assert result.verifications[0].metadata["missing_test_surface"] == [
        "missing_test_surface"
    ]


async def test_declared_test_surface_is_accepted() -> None:
    task = make_task()
    candidate = make_candidate(
        location=_location(),
        metadata={"test_surface": {"entry": "fuzz_target_c"}},
    )
    verifier = RecordingVerifier(VulnerabilityStatus.REJECTED)

    result = await VerificationAgent(verifier).run(
        task, AnalysisContext(task=task, findings=[candidate]),
    )

    assert verifier.called_ids == ["v1"]
    assert result.verifications[0].status is VulnerabilityStatus.REJECTED
