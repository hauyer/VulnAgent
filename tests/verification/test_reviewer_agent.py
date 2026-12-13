"""Unit tests for P7 ReviewerAgent (independent structural second check)."""

from vulnagent.agents import ReviewerAgent
from vulnagent.contracts import (
    AnalysisContext,
    Evidence,
    EvidenceType,
    Target,
    TargetType,
    Task,
    VerificationResult,
    VulnerabilityCandidate,
    VulnerabilityLocation,
    VulnerabilityStatus,
)


def make_evidence(evidence_id: str) -> Evidence:
    return Evidence(
        evidence_id=evidence_id,
        task_id="task-1",
        evidence_type=EvidenceType.SOURCE_LOCATION,
        source="source_audit",
        description="candidate location",
        reliability=0.6,
        created_by="source_audit",
    )


def make_candidate(vulnerability_id: str = "v1", *, evidence_ids: list[str] | None = None) -> VulnerabilityCandidate:
    return VulnerabilityCandidate(
        vulnerability_id=vulnerability_id,
        task_id="task-1",
        title="Potential command injection",
        vulnerability_type="command_injection",
        description="User input may reach an unsafe sink.",
        target_id="target-1",
        location=VulnerabilityLocation(file_path="a.c", function_name="parse", line_start=1, line_end=2),
        source_agent="source_audit",
        source_type="source",
        confidence=0.6,
        severity="HIGH",
        evidence_ids=evidence_ids or [],
    )


def make_verification(vulnerability_id: str = "v1", *, status: VulnerabilityStatus = VulnerabilityStatus.CONFIRMED) -> VerificationResult:
    return VerificationResult(
        vulnerability_id=vulnerability_id,
        task_id="task-1",
        status=status,
        confidence=0.6,
        rationale="independent verification",
        evidence_ids=["e1"],
    )


def make_task() -> Task:
    return Task(task_id="task-1", target=Target(target_id="target-1", path="proj", target_type=TargetType.SOURCE))


async def run_review(findings, *, evidence=None, verifications=None) -> dict:
    task = make_task()
    context = AnalysisContext(
        task=task,
        findings=findings,
        evidence=evidence or [],
        verifications=verifications or [],
    )
    result = await ReviewerAgent().run(task, context)
    return result.messages[0].payload  # REVIEW_RESULT payload


async def test_reviewer_passes_when_evidence_and_verification_are_consistent() -> None:
    evidence = make_evidence("e1")
    finding = make_candidate(evidence_ids=["e1"])
    finding.status = VulnerabilityStatus.CONFIRMED
    payload = await run_review([finding], evidence=[evidence], verifications=[make_verification()])
    assert payload["review_passed"] is True
    assert payload["review_notes"] == []


async def test_review_requires_every_reference_and_uses_latest_verdict() -> None:
    evidence = make_evidence("e1")
    finding = make_candidate(evidence_ids=["e1", "missing"])
    finding.status = VulnerabilityStatus.CONFIRMED
    verdict = make_verification()
    verdict.evidence_ids.append("missing-in-verification")
    payload = await run_review([finding], evidence=[evidence], verifications=[verdict])
    assert not payload["review_passed"]
    assert "missing evidence: v1" in payload["review_notes"]
    assert "missing verification evidence: v1" in payload["review_notes"]
    finding.evidence_ids = ["e1"]
    latest = make_verification()
    payload = await run_review([finding], evidence=[evidence], verifications=[verdict, latest])
    assert payload["review_passed"]
    latest.task_id = "foreign"
    payload = await run_review([finding], evidence=[evidence], verifications=[latest])
    assert not payload["review_passed"]


async def test_reviewer_flags_duplicate_finding() -> None:
    evidence = make_evidence("e1")
    a = make_candidate("v1", evidence_ids=["e1"])
    b = make_candidate("v1", evidence_ids=["e1"])  # same vulnerability_id emitted twice
    payload = await run_review([a, b], evidence=[evidence])
    assert any("duplicate finding" in note for note in payload["review_notes"])


async def test_reviewer_flags_missing_evidence() -> None:
    finding = make_candidate(evidence_ids=[])  # no evidence attached
    payload = await run_review([finding])
    assert any("missing evidence" in note for note in payload["review_notes"])


async def test_reviewer_flags_missing_verification() -> None:
    evidence = make_evidence("e1")
    finding = make_candidate(evidence_ids=["e1"])
    payload = await run_review([finding], evidence=[evidence], verifications=[])
    assert any("missing verification" in note for note in payload["review_notes"])


async def test_reviewer_flags_status_mismatch() -> None:
    evidence = make_evidence("e1")
    finding = make_candidate(evidence_ids=["e1"])
    finding.status = VulnerabilityStatus.CONFIRMED
    payload = await run_review(
        [finding],
        evidence=[evidence],
        verifications=[make_verification(status=VulnerabilityStatus.REJECTED)],
    )
    assert any("status mismatch" in note for note in payload["review_notes"])


async def test_reviewer_flags_missing_required_field() -> None:
    evidence = make_evidence("e1")
    finding = make_candidate(evidence_ids=["e1"])
    finding.title = ""
    payload = await run_review([finding], evidence=[evidence], verifications=[make_verification()])
    assert any("missing required field" in note for note in payload["review_notes"])


async def test_reviewer_passes_on_empty_findings() -> None:
    payload = await run_review([])
    assert payload["review_passed"] is True
    assert payload["reviewed"] == 0


async def test_reviewer_unassessed_severity_is_advisory_not_blocking() -> None:
    # R7: a confirmed finding with consistent evidence and verification must not
    # fail review just because it did not carry the structured severity report;
    # the observation is still emitted as a non-blocking advisory.
    evidence = make_evidence("e1")
    finding = make_candidate(evidence_ids=["e1"])
    finding.status = VulnerabilityStatus.CONFIRMED
    finding.metadata.pop("severity_assessment", None)
    payload = await run_review([finding], evidence=[evidence], verifications=[make_verification()])
    assert payload["review_passed"] is True
    assert payload["review_notes"] == []
    assert any("severity not evidence-assessed" in n for n in payload["advisory_notes"])


def codes(payload: dict) -> list[str]:
    return [issue["code"] for issue in payload["issues"]]


async def test_review_payload_carries_structured_issues() -> None:
    payload = await run_review([make_candidate(evidence_ids=[])])
    assert payload["review_schema"] == "review/2"
    assert payload["blocking_count"] == len(payload["review_notes"])
    assert payload["advisory_count"] == len(payload["advisory_notes"])
    assert codes(payload) == [
        "EVIDENCE_MISSING", "VERDICT_MISSING", "SEVERITY_UNAVAILABLE"]
    issue = payload["issues"][0]
    assert issue["severity"] == "blocking"
    assert issue["subject_type"] == "finding"
    assert issue["subject_id"] == "v1"
    assert issue["message"] == "missing evidence: v1"


async def test_status_and_verification_evidence_have_their_own_codes() -> None:
    evidence = make_evidence("e1")
    finding = make_candidate(evidence_ids=["e1"])
    finding.status = VulnerabilityStatus.CONFIRMED
    verdict = make_verification(status=VulnerabilityStatus.REJECTED)
    verdict.evidence_ids.append("missing-in-verification")
    payload = await run_review([finding], evidence=[evidence], verifications=[verdict])
    found = codes(payload)
    assert "VERDICT_STATUS_MISMATCH" in found
    assert "VERDICT_EVIDENCE_MISSING" in found
    assert payload["review_passed"] is False


async def test_foreign_verification_is_treated_as_missing_verdict() -> None:
    evidence = make_evidence("e1")
    finding = make_candidate(evidence_ids=["e1"])
    verdict = make_verification()
    verdict.task_id = "foreign"
    payload = await run_review([finding], evidence=[evidence], verifications=[verdict])
    assert codes(payload).count("VERDICT_MISSING") == 1
    assert "verification identity mismatch: v1" in payload["review_notes"]


async def test_duplicate_and_foreign_evidence_codes() -> None:
    evidence = make_evidence("e1")
    foreign = make_evidence("e2")
    foreign.task_id = "other-task"
    finding = make_candidate(evidence_ids=["e1"])
    payload = await run_review([finding], evidence=[evidence, foreign])
    assert "EVIDENCE_FOREIGN_TASK" in codes(payload)
    payload = await run_review([finding, make_candidate("v1", evidence_ids=["e1"])],
                              evidence=[evidence])
    assert "FINDING_DUPLICATED" in codes(payload)


async def test_identity_field_problems_use_one_code() -> None:
    evidence = make_evidence("e1")
    finding = make_candidate(evidence_ids=["e1"])
    finding.title = ""
    finding.confidence = 1.5
    payload = await run_review([finding], evidence=[evidence], verifications=[make_verification()])
    assert codes(payload).count("FINDING_IDENTITY_MISMATCH") == 2


async def test_advisories_never_block_review() -> None:
    evidence = make_evidence("e1")
    finding = make_candidate(evidence_ids=["e1"])
    finding.status = VulnerabilityStatus.CONFIRMED
    finding.metadata["root_cause_identity"] = {"dedup_key": "k1"}
    other = make_candidate("v2", evidence_ids=["e1"])
    other.status = VulnerabilityStatus.CONFIRMED
    other.metadata["root_cause_identity"] = {"dedup_key": "k1"}
    payload = await run_review(
        [finding, other], evidence=[evidence],
        verifications=[make_verification(), make_verification("v2")],
    )
    assert payload["review_passed"] is True
    assert set(codes(payload)) == {"SEVERITY_UNAVAILABLE", "ROOT_CAUSE_SHARED"}
    assert all(issue["severity"] == "advisory" for issue in payload["issues"])


async def test_previous_review_with_other_inputs_is_reported_stale() -> None:
    from vulnagent.contracts import AgentMessage, AgentMessageType

    evidence = make_evidence("e1")
    finding = make_candidate(evidence_ids=["e1"])
    finding.status = VulnerabilityStatus.CONFIRMED
    old = AgentMessage(
        message_id="m-old", task_id="task-1", sender="reviewer", receiver="report",
        message_type=AgentMessageType.REVIEW_RESULT,
        payload={"review_identity": "0" * 64, "reviewed": 0, "review_passed": True,
                 "review_notes": []},
    )
    task = make_task()
    context = AnalysisContext(
        task=task, findings=[finding], evidence=[evidence],
        verifications=[make_verification()], messages=[old],
    )
    result = await ReviewerAgent().run(task, context)
    payload = result.messages[0].payload
    assert "REVIEW_STALE" in codes(payload)
    assert payload["review_passed"] is True
