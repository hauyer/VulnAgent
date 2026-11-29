"""R4 source half: the bare EvidenceVerifier may not CONFIRM without execution.

These tests exercise ``EvidenceVerifier`` directly (no VerificationAgent, no
ReplayBackedVerifier) so they lock the verifier itself, not only the agent-side
static-lead gate:

  * no runtime evidence + usable location + >=2 independent probative sources
    must stay UNCERTAIN;
  * runtime proof still CONFIRMs;
  * a declared surface (``test_surface``, ``replay_context``, ...) is only a
    *request* to execute: it becomes a surface solely when it references a
    completed run manifest that verifies on disk (matching run id, terminal
    exit code/state, artifact hashes).  "The path points at a real file" no
    longer confirms, and a structurally complete but dangling job reference is
    rejected.
"""

from __future__ import annotations

from vulnagent.contracts import (
    Evidence,
    EvidenceType,
    VerificationContext,
    VulnerabilityCandidate,
    VulnerabilityLocation,
    VulnerabilityStatus,
)
from vulnagent.verification.evidence_verifier import EvidenceVerifier

TASK_ID = "task-exec-gate"


def _candidate(
    *,
    metadata: dict | None = None,
    evidence_ids: tuple[str, ...] = (),
) -> VulnerabilityCandidate:
    return VulnerabilityCandidate(
        vulnerability_id="v1",
        task_id=TASK_ID,
        title="Potential command injection",
        vulnerability_type="command_injection",
        description="User input may reach an unsafe sink.",
        target_id="target",
        location=VulnerabilityLocation(
            file_path="app/parser.py", function_name="parse_cmd",
            line_start=40, line_end=48,
        ),
        source_agent="source_audit",
        source_type="source",
        confidence=0.6,
        severity="HIGH",
        evidence_ids=list(evidence_ids),
        metadata=dict(metadata or {}),
    )


def _evidence(evidence_id: str, evidence_type: EvidenceType) -> Evidence:
    return Evidence(
        evidence_id=evidence_id,
        task_id=TASK_ID,
        evidence_type=evidence_type,
        source="static_audit",
        description=f"{evidence_type.value} signal",
        reliability=0.7,
        created_by="source_audit",
    )


def _static_corroboration() -> list[Evidence]:
    """Two distinct probative types -> two independent sources."""
    return [
        _evidence("e-loc", EvidenceType.SOURCE_LOCATION),
        _evidence("e-snip", EvidenceType.CODE_SNIPPET),
    ]


def _context(evidence: list[Evidence], *, metadata: dict | None = None) -> VerificationContext:
    return VerificationContext(
        task_id=TASK_ID, evidence=evidence, metadata=dict(metadata or {}),
    )


async def test_static_corroboration_without_surface_stays_uncertain() -> None:
    """The lock: no runtime evidence, correct location, 2 sources -> no CONFIRMED."""
    evidence = _static_corroboration()
    candidate = _candidate(
        evidence_ids=tuple(item.evidence_id for item in evidence),
    )
    result = await EvidenceVerifier().verify(
        candidate, _context(evidence),
    )

    assert result.status is VulnerabilityStatus.UNCERTAIN
    assert result.metadata["stage"] == "static_only_no_execution_surface"
    assert result.metadata["confirmation_basis"] is None
    assert result.metadata["independent_count"] == 2
    # The static layer itself is honest about what it saw.
    assert result.metadata["layers"]["root_cause_supported"] is True


async def test_runtime_evidence_still_confirms() -> None:
    """Runtime proof remains the strongest, execution-backed confirmation."""
    evidence = [*_static_corroboration(), _evidence("e-crash", EvidenceType.CRASH_LOG)]
    candidate = _candidate(
        evidence_ids=tuple(item.evidence_id for item in evidence),
    )
    result = await EvidenceVerifier().verify(candidate, _context(evidence))

    assert result.status is VulnerabilityStatus.CONFIRMED
    assert result.metadata["confirmation_basis"] == "runtime_proof"
    assert result.metadata["stage"] == "runtime_proof"


async def test_completed_execution_record_allows_static_corroboration(
    tmp_path, execution_record
) -> None:
    """A validated completed-run manifest is a legitimate non-runtime basis."""
    run_id = execution_record()
    evidence = _static_corroboration()
    candidate = _candidate(
        metadata={"verification_run_id": run_id},
        evidence_ids=tuple(item.evidence_id for item in evidence),
    )
    result = await EvidenceVerifier(artifact_root=tmp_path).verify(
        candidate, _context(evidence),
    )

    assert result.status is VulnerabilityStatus.CONFIRMED
    assert result.metadata["confirmation_basis"] == "execution_record"
    assert result.metadata["execution_surface"] == "execution_record"
    assert result.metadata["execution_run_id"] == run_id


async def test_test_surface_pointing_at_real_file_is_not_an_execution_record(
    tmp_path,
) -> None:
    """The exact hole closed here: an existing file is not evidence of a run."""
    (tmp_path / "harness.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    evidence = _static_corroboration()
    candidate = _candidate(
        metadata={"test_surface": {"harness": "harness.sh"}},
        evidence_ids=tuple(item.evidence_id for item in evidence),
    )
    result = await EvidenceVerifier(artifact_root=tmp_path).verify(
        candidate, _context(evidence),
    )

    assert result.status is VulnerabilityStatus.UNCERTAIN
    assert result.metadata["stage"] == "static_only_no_execution_surface"


async def test_replay_context_without_completed_run_is_not_a_surface(tmp_path) -> None:
    """A replay job hand-off (input + target) is a request, not an execution."""
    (tmp_path / "trigger.bin").write_bytes(b"\x00\x01")
    evidence = _static_corroboration()
    candidate = _candidate(
        metadata={
            "replay_context": {
                "replay_job_id": "job-issued-not-run",
                "input_path": "trigger.bin",
                "vuln_sources": ["src/parser.c"],
            },
        },
        evidence_ids=tuple(item.evidence_id for item in evidence),
    )
    result = await EvidenceVerifier(artifact_root=tmp_path).verify(
        candidate, _context(evidence),
    )

    assert result.status is VulnerabilityStatus.UNCERTAIN
    assert result.metadata["stage"] == "static_only_no_execution_surface"


async def test_replay_context_referencing_completed_run_confirms(
    tmp_path, execution_record
) -> None:
    """Once the replay actually ran, its manifest reference is a real surface."""
    run_id = execution_record()
    evidence = _static_corroboration()
    candidate = _candidate(
        metadata={
            "replay_context": {
                "replay_job_id": "job-issued-not-run",
                "verification_run_id": run_id,
                "input_path": "trigger.bin",
                "vuln_sources": ["src/parser.c"],
            },
        },
        evidence_ids=tuple(item.evidence_id for item in evidence),
    )
    result = await EvidenceVerifier(artifact_root=tmp_path).verify(
        candidate, _context(evidence),
    )

    assert result.status is VulnerabilityStatus.CONFIRMED
    assert result.metadata["confirmation_basis"] == "execution_record"
    assert result.metadata["execution_surface"] == "replay_context"
    assert result.metadata["execution_run_id"] == run_id


async def test_replay_context_referencing_missing_job_is_not_a_surface(
    tmp_path,
) -> None:
    """Structurally complete but the referenced job record does not exist."""
    evidence = _static_corroboration()
    candidate = _candidate(
        metadata={
            "replay_context": {
                "verification_run_id": "verify-run-does-not-exist",
                "input_path": "trigger.bin",
                "vuln_sources": ["src/parser.c"],
            },
        },
        evidence_ids=tuple(item.evidence_id for item in evidence),
    )
    result = await EvidenceVerifier(artifact_root=tmp_path).verify(
        candidate, _context(evidence),
    )

    assert result.status is VulnerabilityStatus.UNCERTAIN
    assert result.metadata["stage"] == "static_only_no_execution_surface"


async def test_execution_record_with_tampered_artifact_is_not_a_surface(
    tmp_path, execution_record
) -> None:
    """A manifest whose artifact hash no longer matches is not an execution record."""
    run_id = execution_record(tamper=True)
    evidence = _static_corroboration()
    candidate = _candidate(
        metadata={"verification_run_id": run_id},
        evidence_ids=tuple(item.evidence_id for item in evidence),
    )
    result = await EvidenceVerifier(artifact_root=tmp_path).verify(
        candidate, _context(evidence),
    )

    assert result.status is VulnerabilityStatus.UNCERTAIN
    assert result.metadata["stage"] == "static_only_no_execution_surface"


async def test_execution_record_without_terminal_state_is_not_a_surface(
    tmp_path, execution_record
) -> None:
    """A manifest that never recorded an exit code or run state did not finish."""
    run_id = execution_record(exit_code=None, state=None)
    evidence = _static_corroboration()
    candidate = _candidate(
        metadata={"verification_run_id": run_id},
        evidence_ids=tuple(item.evidence_id for item in evidence),
    )
    result = await EvidenceVerifier(artifact_root=tmp_path).verify(
        candidate, _context(evidence),
    )

    assert result.status is VulnerabilityStatus.UNCERTAIN
    assert result.metadata["stage"] == "static_only_no_execution_surface"


async def test_execution_record_with_mismatched_run_id_is_not_a_surface(
    tmp_path, execution_record
) -> None:
    """The manifest identity must match the referenced run id."""
    run_id = execution_record(identity="some-other-run")
    evidence = _static_corroboration()
    candidate = _candidate(
        metadata={"verification_run_id": run_id},
        evidence_ids=tuple(item.evidence_id for item in evidence),
    )
    result = await EvidenceVerifier(artifact_root=tmp_path).verify(
        candidate, _context(evidence),
    )

    assert result.status is VulnerabilityStatus.UNCERTAIN
    assert result.metadata["stage"] == "static_only_no_execution_surface"


async def test_sentinel_test_surface_is_not_a_surface() -> None:
    """An honesty sentinel cannot unblock a static-only lead."""
    evidence = _static_corroboration()
    candidate = _candidate(
        metadata={"test_surface": "unavailable"},
        evidence_ids=tuple(item.evidence_id for item in evidence),
    )
    result = await EvidenceVerifier().verify(
        candidate, _context(evidence),
    )

    assert result.status is VulnerabilityStatus.UNCERTAIN
    assert result.metadata["stage"] == "static_only_no_execution_surface"


async def test_test_surface_nonexistent_file_is_not_a_surface(tmp_path) -> None:
    """A forged surface naming a file that does not exist must not confirm."""
    evidence = _static_corroboration()
    candidate = _candidate(
        metadata={"test_surface": {"harness": "ghost-harness.sh"}},
        evidence_ids=tuple(item.evidence_id for item in evidence),
    )
    result = await EvidenceVerifier(artifact_root=tmp_path).verify(
        candidate, _context(evidence),
    )

    assert result.status is VulnerabilityStatus.UNCERTAIN
    assert result.metadata["stage"] == "static_only_no_execution_surface"
    assert result.metadata["surface_grounding"] == "unresolved"


async def test_test_surface_out_of_range_line_is_not_a_surface(tmp_path) -> None:
    """A real file with a line outside the file is still a forged surface."""
    (tmp_path / "parser.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
    evidence = _static_corroboration()
    candidate = _candidate(
        metadata={"test_surface": {"file": "parser.c", "line_start": 999}},
        evidence_ids=tuple(item.evidence_id for item in evidence),
    )
    result = await EvidenceVerifier(artifact_root=tmp_path).verify(
        candidate, _context(evidence),
    )

    assert result.status is VulnerabilityStatus.UNCERTAIN
    assert result.metadata["stage"] == "static_only_no_execution_surface"


async def test_symbol_only_test_surface_is_not_a_surface(tmp_path) -> None:
    """A bare symbol name cannot be resolved from filesystem facts."""
    evidence = _static_corroboration()
    candidate = _candidate(
        metadata={"test_surface": {"entry": "parse_cmd"}},
        evidence_ids=tuple(item.evidence_id for item in evidence),
    )
    result = await EvidenceVerifier(artifact_root=tmp_path).verify(
        candidate, _context(evidence),
    )

    assert result.status is VulnerabilityStatus.UNCERTAIN
    assert result.metadata["stage"] == "static_only_no_execution_surface"


async def test_dangling_replay_context_is_not_a_surface(tmp_path) -> None:
    """A structurally valid replay context pointing at a missing artifact fails."""
    evidence = _static_corroboration()
    candidate = _candidate(
        metadata={
            "replay_context": {
                "input_path": "missing/trigger.bin",
                "vuln_sources": ["src/parser.c"],
            },
        },
        evidence_ids=tuple(item.evidence_id for item in evidence),
    )
    result = await EvidenceVerifier(artifact_root=tmp_path).verify(
        candidate, _context(evidence),
    )

    assert result.status is VulnerabilityStatus.UNCERTAIN
    assert result.metadata["stage"] == "static_only_no_execution_surface"

