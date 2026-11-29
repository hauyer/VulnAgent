"""Replay-as-oracle: unconfirmed static leads are sent to a real execution.

The inverted trigger in ``ReplayBackedVerifier`` exercises a non-CONFIRMED lead
once (when it has a location and a constructible execution input) instead of
waiting for the rule layer to confirm it first.  These tests pin the wiring and
the failure semantics with a fake executor; no Docker/container is required.

Locked behaviours:

* an unconfirmed static lead is actually handed to the replay adapter;
* a run that does not reproduce a fault stays UNCERTAIN with ``no_crash``;
* budget exhaustion and an unavailable toolchain stay UNCERTAIN (never
  confirmed, and the lead is not dropped or marked excluded);
* a forged execution record cannot be turned into CONFIRMED.
"""

from __future__ import annotations

import pytest

from vulnagent.contracts import (
    Evidence,
    EvidenceType,
    VerificationContext,
    VerificationResult,
    VulnerabilityCandidate,
    VulnerabilityLocation,
    VulnerabilityStatus,
)
from vulnagent.verification.evidence_verifier import EvidenceVerifier
from vulnagent.verification.replay_backed_verifier import ReplayBackedVerifier

TASK = "t-oracle"

_REPLAY_CONTEXT = {"vuln_sources": ["src/parser.c"], "input_path": "in.bin"}


def _candidate(*, metadata: dict | None = None) -> VulnerabilityCandidate:
    if metadata is None:
        metadata = {"replay_context": dict(_REPLAY_CONTEXT)}
    return VulnerabilityCandidate(
        vulnerability_id="v-1",
        task_id=TASK,
        title="Potential command injection",
        vulnerability_type="command_injection",
        description="A static lead with no runtime evidence yet.",
        target_id="target-1",
        location=VulnerabilityLocation(file_path="src/parser.c", line_start=10),
        source_agent="source_audit",
        source_type="source",
        confidence=0.5,
        severity="HIGH",
        metadata=dict(metadata),
    )


def _ctx(evidence: list[Evidence] | None = None) -> VerificationContext:
    return VerificationContext(task_id=TASK, evidence=list(evidence or []))


class _UnconfirmedBase:
    """The rule layer returns an honest static-only UNCERTAIN."""

    async def verify(self, candidate, context) -> VerificationResult:
        return VerificationResult(
            vulnerability_id=candidate.vulnerability_id,
            task_id=context.task_id,
            status=VulnerabilityStatus.UNCERTAIN,
            confidence=0.4,
            rationale="static-only lead; no execution record",
            evidence_ids=["ev-static"],
            metadata={"stage": "static_only_no_execution_surface"},
        )


class _FakeReplay:
    """A controllable executor; records how many times it was invoked."""

    def __init__(self, result: VerificationResult) -> None:
        self._result = result
        self.calls = 0

    async def verify(self, candidate, context) -> VerificationResult:
        self.calls += 1
        return self._result


def _replay_result(
    status: VulnerabilityStatus,
    *,
    fault: bool | None = None,
    classification: str | None = None,
    run_id: str | None = None,
    rationale: str = "",
) -> VerificationResult:
    metadata: dict = {}
    if classification is not None:
        metadata["failure_classification"] = classification
    if fault is not None:
        metadata["replay"] = {"fault_reproduced": fault}
    if run_id is not None:
        metadata["independent_run_id"] = run_id
    return VerificationResult(
        vulnerability_id="v-1",
        task_id=TASK,
        status=status,
        confidence=0.9 if status is VulnerabilityStatus.CONFIRMED else 0.0,
        rationale=rationale,
        evidence_ids=["ev-run"] if run_id else [],
        metadata=metadata,
    )


@pytest.mark.asyncio
async def test_unconfirmed_static_lead_is_sent_to_replay() -> None:
    replay = _FakeReplay(
        _replay_result(
            VulnerabilityStatus.CONFIRMED,
            fault=True,
            run_id="verify-abc",
            rationale="the independent run reproduced the fault",
        )
    )
    verifier = ReplayBackedVerifier(base=_UnconfirmedBase(), replay=replay)
    result = await verifier.verify(_candidate(), _ctx())

    assert replay.calls == 1
    assert result.status is VulnerabilityStatus.CONFIRMED
    assert result.metadata["replay_trigger"]["outcome"] == "confirmed"
    assert result.metadata["failure_classification"] == "target_fault"
    assert result.metadata["independent_run_id"] == "verify-abc"
    # Evidence from both the static lead and the real run is preserved.
    assert set(result.evidence_ids) == {"ev-static", "ev-run"}


@pytest.mark.asyncio
async def test_replay_without_crash_stays_uncertain() -> None:
    replay = _FakeReplay(
        _replay_result(
            VulnerabilityStatus.UNCERTAIN,
            fault=False,
            classification="replay_not_reproduced",
        )
    )
    verifier = ReplayBackedVerifier(base=_UnconfirmedBase(), replay=replay)
    result = await verifier.verify(_candidate(), _ctx())

    assert replay.calls == 1
    assert result.status is VulnerabilityStatus.UNCERTAIN
    assert result.status is not VulnerabilityStatus.CONFIRMED
    assert result.metadata["replay_trigger"]["outcome"] == "no_crash"
    assert result.metadata["replay"]["fault_reproduced"] is False


@pytest.mark.asyncio
async def test_clean_run_without_crash_rejected_becomes_uncertain() -> None:
    # The real ReplayVerifier reports a clean run that never crashed as
    # REJECTED with ``failure_classification=None`` and
    # ``verification_record.fault_reproduced=False``.  On the oracle path this
    # must NOT exclude the lead: it is an inability to reproduce, not a
    # determination, so it is rewritten to UNCERTAIN + ``no_crash``.
    replay = _FakeReplay(
        VerificationResult(
            vulnerability_id="v-1",
            task_id=TASK,
            status=VulnerabilityStatus.REJECTED,
            confidence=0.9,
            rationale="independent run exited cleanly; fault not reproduced",
            evidence_ids=["ev-run"],
            metadata={
                "verification_record": {"fault_reproduced": False},
            },
        )
    )
    verifier = ReplayBackedVerifier(base=_UnconfirmedBase(), replay=replay)
    result = await verifier.verify(_candidate(), _ctx())

    assert replay.calls == 1
    assert result.status is VulnerabilityStatus.UNCERTAIN
    assert result.status is not VulnerabilityStatus.CONFIRMED
    assert result.status is not VulnerabilityStatus.REJECTED
    assert result.metadata["replay_trigger"]["outcome"] == "no_crash"


@pytest.mark.asyncio
async def test_replay_budget_exhausted_stays_uncertain() -> None:
    # ReplayVerifier keeps a budget-deferred run at CANDIDATE; the oracle path
    # must surface it as UNCERTAIN with an explicit reason.
    replay = _FakeReplay(
        _replay_result(
            VulnerabilityStatus.CANDIDATE, classification="budget_exhausted",
        )
    )
    verifier = ReplayBackedVerifier(base=_UnconfirmedBase(), replay=replay)
    result = await verifier.verify(_candidate(), _ctx())

    assert replay.calls == 1
    assert result.status is VulnerabilityStatus.UNCERTAIN
    assert result.metadata["replay_trigger"]["outcome"] == "budget_exhausted"


@pytest.mark.asyncio
async def test_replay_unavailable_stays_uncertain() -> None:
    replay = _FakeReplay(
        _replay_result(
            VulnerabilityStatus.UNCERTAIN,
            classification="harness_env_fault",
            rationale="container replay unavailable",
        )
    )
    verifier = ReplayBackedVerifier(base=_UnconfirmedBase(), replay=replay)
    result = await verifier.verify(_candidate(), _ctx())

    assert replay.calls == 1
    assert result.status is VulnerabilityStatus.UNCERTAIN
    assert result.metadata["replay_trigger"]["outcome"] == "replay_unavailable"
    # The lead is kept (not dropped / not excluded / not confirmed).
    assert result.status is not VulnerabilityStatus.REJECTED


@pytest.mark.asyncio
async def test_lead_without_execution_input_is_not_sent_to_replay() -> None:
    class _NeverCalled:
        async def verify(self, candidate, context):
            raise AssertionError("a lead without an execution input must not run")

    # No replay_context / replay_config -> nothing to execute.
    verifier = ReplayBackedVerifier(
        base=_UnconfirmedBase(), replay=_NeverCalled(),
    )
    result = await verifier.verify(_candidate(metadata={}), _ctx())

    assert result.status is VulnerabilityStatus.UNCERTAIN


@pytest.mark.asyncio
async def test_forged_execution_record_is_not_confirmed(
    tmp_path, execution_record
) -> None:
    # A structurally complete replay_context whose referenced run manifest was
    # tampered with must not confirm: the base rejects the record as a surface,
    # and the real run itself did not reproduce a fault.
    run_id = execution_record(tamper=True)
    candidate = _candidate(
        metadata={
            "verification_run_id": run_id,
            "replay_context": {
                "verification_run_id": run_id,
                "vuln_sources": ["src/parser.c"],
                "input_path": "in.bin",
            },
        }
    )
    candidate.evidence_ids = ["e1", "e2"]
    evidence = [
        Evidence(
            evidence_id="e1", task_id=TASK,
            evidence_type=EvidenceType.SOURCE_LOCATION, source="tool-a",
            description="source location", reliability=0.7, created_by="tool-a",
        ),
        Evidence(
            evidence_id="e2", task_id=TASK,
            evidence_type=EvidenceType.CODE_SNIPPET, source="tool-b",
            description="code snippet", reliability=0.7, created_by="tool-b",
        ),
    ]
    replay = _FakeReplay(
        _replay_result(
            VulnerabilityStatus.UNCERTAIN,
            fault=False,
            classification="replay_not_reproduced",
        )
    )
    verifier = ReplayBackedVerifier(
        base=EvidenceVerifier(artifact_root=tmp_path), replay=replay,
    )
    result = await verifier.verify(candidate, _ctx(evidence))

    assert replay.calls == 1
    assert result.status is VulnerabilityStatus.UNCERTAIN
    assert result.status is not VulnerabilityStatus.CONFIRMED
    assert result.metadata["replay_trigger"]["outcome"] == "no_crash"
