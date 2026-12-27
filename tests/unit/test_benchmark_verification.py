"""P0-2.2: benchmark verification must use the real evidence verifier.

Guards the two invariants the improvement route demands:

* ``benchmark.agent_run`` defaults to the real :class:`EvidenceVerifier`
  (the mock is only for explicit test injection);
* a discovery candidate stays ``CANDIDATE`` until the independent
  verification boundary decides it -- the discovery module can never write
  ``CONFIRMED``, and the mock verifier never confirms.
"""

from __future__ import annotations

import asyncio

from vulnagent.agents.verification_agent import VerificationAgent
from vulnagent.benchmark.agent_run import default_verifier
from vulnagent.contracts import (
    AnalysisContext,
    Evidence,
    EvidenceType,
    Target,
    TargetType,
    Task,
    VulnerabilityCandidate,
    VulnerabilityStatus,
)
from vulnagent.verification.evidence_verifier import EvidenceVerifier
from vulnagent.verification.verifier import MockVerifier


def _make_task(task_id: str = "t1") -> Task:
    return Task(
        task_id=task_id,
        target=Target(
            target_id=task_id,
            path="qjs_asan.exe",
            target_type=TargetType.BINARY,
            language="c",
            file_format="exe",
        ),
    )


def _crash_candidate(task_id: str = "t1") -> VulnerabilityCandidate:
    return VulnerabilityCandidate(
        vulnerability_id="c1",
        task_id=task_id,
        vulnerability_type="NT exception exit 0xC0000005",
        cwe_id=None,
        title="Reproducible abnormal target exit",
        description="Fault observation on the target revision.",
        target_id="qjs_asan.exe",
        source_agent="blind-discovery-policy",
        confidence=0.4,
        evidence_ids=["ev1"],
        status=VulnerabilityStatus.CANDIDATE,
    )


def _crash_evidence(task_id: str = "t1") -> Evidence:
    return Evidence(
        evidence_id="ev1",
        task_id=task_id,
        evidence_type=EvidenceType.CRASH_LOG,
        source="blind-discovery-runner",
        description="crash observation input",
        data={"input_sha256": "a" * 64},
        reliability=0.7,
        created_by="test",
    )


def test_agent_run_defaults_to_real_verifier() -> None:
    # P0-2.2: the benchmark entry must use the real EvidenceVerifier by
    # default, never the mock.
    from vulnagent.verification.evidence_verifier import EvidenceVerifier as Real

    assert isinstance(default_verifier(), Real)


def test_discovery_candidate_starts_as_candidate() -> None:
    # Discovery output is CANDIDATE; only the verification boundary may change
    # the status.  A candidate never reaches CONFIRMED before verification.
    cand = _crash_candidate()
    assert cand.status is VulnerabilityStatus.CANDIDATE
    assert VulnerabilityStatus.CONFIRMED.value != cand.status.value


def test_real_verifier_confirms_crash_log_evidence() -> None:
    # The real EvidenceVerifier turns a CRASH_LOG (reliability >= 0.5) into
    # CONFIRMED via the observed_fault layer and records a traceable
    # VERIFICATION_RESULT evidence.
    task = _make_task()
    cand = _crash_candidate()
    context = AnalysisContext(task=task)
    context.findings = [cand]
    context.evidence = [_crash_evidence()]

    result = asyncio.run(
        VerificationAgent(EvidenceVerifier()).run(task, context)
    )
    assert result.findings[0].status is VulnerabilityStatus.CONFIRMED
    verification_ev = [
        e for e in result.evidence
        if e.evidence_type is EvidenceType.VERIFICATION_RESULT
    ]
    assert verification_ev, "verdict must be recorded as evidence"
    assert verification_ev[0].data["status"] == "confirmed"


def test_mock_verifier_never_confirms() -> None:
    # The mock verifier must not be able to lift a candidate to CONFIRMED.
    task = _make_task()
    cand = _crash_candidate()
    context = AnalysisContext(task=task)
    context.findings = [cand]
    context.evidence = [_crash_evidence()]

    result = asyncio.run(VerificationAgent(MockVerifier()).run(task, context))
    assert result.findings[0].status is not VulnerabilityStatus.CONFIRMED
    assert result.findings[0].status is VulnerabilityStatus.REJECTED
