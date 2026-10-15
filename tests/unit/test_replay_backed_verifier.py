"""P0-3: ReplayBackedVerifier formal-path gate tests.

A rule-layer CONFIRMED that cannot be independently re-executed must NOT stand
as CONFIRMED on the formal service path -- it is downgraded to UNCERTAIN and
tagged ``insufficient_evidence``.  Only an independent replay that reproduces
the fault (and, when fixed sources are configured, confirms the fix) may
produce CONFIRMED, tagged ``target_fault``.
"""

from __future__ import annotations

import pytest

from vulnagent.contracts import (
    VerificationContext,
    VerificationResult,
    VulnerabilityCandidate,
    VulnerabilityLocation,
    VulnerabilityStatus,
)
from vulnagent.verification.replay_backed_verifier import ReplayBackedVerifier


def _candidate() -> VulnerabilityCandidate:
    return VulnerabilityCandidate(
        vulnerability_id="v-1",
        task_id="t-1",
        title="heap overflow",
        vulnerability_type="heap_overflow",
        cwe_id="CWE-122",
        description="candidate",
        target_id="target-1",
        location=VulnerabilityLocation(file_path="a.c", line_start=10),
        source_agent="source_audit",
        source_type="source",
        producer="native",
        confidence=0.8,
        severity="HIGH",
        metadata={},
    )


def _ctx() -> VerificationContext:
    return VerificationContext(task_id="t-1")


class _StubBase:
    """Fake EvidenceVerifier that always CONFIRMs with the given evidence."""

    def __init__(self, status: VulnerabilityStatus = VulnerabilityStatus.CONFIRMED):
        self._status = status

    async def verify(self, candidate, context) -> VerificationResult:
        return VerificationResult(
            vulnerability_id=candidate.vulnerability_id,
            task_id=context.task_id,
            status=self._status,
            confidence=0.8,
            rationale="rule layer confirms on supplied evidence",
            evidence_ids=["ev-raw"],
            metadata={},
        )


@pytest.mark.asyncio
async def test_rule_confirmed_without_replay_is_downgraded() -> None:
    verifier = ReplayBackedVerifier(base=_StubBase(), replay=None)
    result = await verifier.verify(_candidate(), _ctx())
    assert result.status is VulnerabilityStatus.UNCERTAIN
    assert result.metadata["failure_classification"] == "insufficient_evidence"
    assert result.metadata["missing_independent_replay"] is True


@pytest.mark.asyncio
async def test_rule_confirmed_without_replay_config_is_downgraded() -> None:
    # A replay verifier exists but the candidate carries no replay_context,
    # so independent re-execution cannot run -> still downgraded.
    class _NoReplay:
        async def verify(self, candidate, context):
            raise AssertionError("must not be called when config is absent")

    verifier = ReplayBackedVerifier(base=_StubBase(), replay=_NoReplay())
    result = await verifier.verify(_candidate(), _ctx())
    assert result.status is VulnerabilityStatus.UNCERTAIN
    assert result.metadata["failure_classification"] == "insufficient_evidence"


@pytest.mark.asyncio
async def test_allow_unreplayed_keeps_legacy_behavior() -> None:
    verifier = ReplayBackedVerifier(
        base=_StubBase(), replay=None, require_independent_replay=False,
    )
    result = await verifier.verify(_candidate(), _ctx())
    assert result.status is VulnerabilityStatus.CONFIRMED
    assert result.metadata["replay_status"] == "not_executed"


@pytest.mark.asyncio
async def test_replay_confirmed_marks_target_fault() -> None:
    class _ReplayOk:
        async def verify(self, candidate, context):
            return VerificationResult(
                vulnerability_id=candidate.vulnerability_id,
                task_id=context.task_id,
                status=VulnerabilityStatus.CONFIRMED,
                confidence=0.9,
                rationale="independent second run reproduced the fault",
                evidence_ids=["ev-replay"],
                metadata={
                    "replay": {
                        "fixed_compared": True, "fix_confirmed": True,
                        "fault_reproduced": True, "root_cause_supported": True,
                        "fix_validated": True, "course_judge_status": "not_judged",
                    },
                    "verification_record": {"verdict_label": "reproduced_and_fixed"},
                },
            )

    c = _candidate()
    c.metadata["replay_context"] = {"vuln_sources": ["a.c"], "input_path": "in.bin"}
    verifier = ReplayBackedVerifier(base=_StubBase(), replay=_ReplayOk())
    result = await verifier.verify(c, _ctx())
    assert result.status is VulnerabilityStatus.CONFIRMED
    assert result.metadata["failure_classification"] == "target_fault"
    # Evidence ids from both runs are merged so the report walks back to raw output.
    assert set(result.evidence_ids) == {"ev-raw", "ev-replay"}
    # section 4-D: the four-tuple is passed through as SEPARATE top-level
    # fields, never collapsed into a single boolean.
    assert result.metadata["fault_reproduced"] is True
    assert result.metadata["root_cause_supported"] is True
    assert result.metadata["fix_validated"] is True
    assert result.metadata["course_judge_status"] == "not_judged"
    assert result.metadata["verification_record"]["verdict_label"] == \
        "reproduced_and_fixed"


@pytest.mark.asyncio
async def test_replay_fix_unvalidated_preserves_four_tuple() -> None:
    """Section 4-D: the replay reproduced the fault with a corroborated root
    cause but the fix was not validated (missing fixed_sources / still
    crashes).  The formal verdict stays UNCERTAIN and keeps the four-tuple
    intact, instead of collapsing everything into a generic env fault."""
    class _ReplayFixUnvalidated:
        async def verify(self, candidate, context):
            return VerificationResult(
                vulnerability_id=candidate.vulnerability_id,
                task_id=context.task_id,
                status=VulnerabilityStatus.UNCERTAIN,
                confidence=0.5,
                rationale="故障重现、修复未验证 (fault reproduced, fix NOT validated)",
                evidence_ids=["ev-replay"],
                metadata={
                    "failure_classification": "fixed_still_crashes",
                    "replay": {
                        "fixed_compared": True, "fix_confirmed": False,
                        "fault_reproduced": True, "root_cause_supported": True,
                        "fix_validated": False, "course_judge_status": "not_judged",
                    },
                    "verification_record": {
                        "verdict_label": "fault_reproduced_fix_unvalidated",
                    },
                },
            )

    c = _candidate()
    c.metadata["replay_context"] = {"vuln_sources": ["a.c"], "input_path": "in.bin"}
    verifier = ReplayBackedVerifier(base=_StubBase(), replay=_ReplayFixUnvalidated())
    result = await verifier.verify(c, _ctx())
    assert result.status is VulnerabilityStatus.UNCERTAIN
    assert result.metadata["failure_classification"] == "fixed_still_crashes"
    assert result.metadata["fault_reproduced"] is True
    assert result.metadata["root_cause_supported"] is True
    assert result.metadata["fix_validated"] is False
    assert result.metadata["course_judge_status"] == "not_judged"
    assert result.metadata["verification_record"]["verdict_label"] == \
        "fault_reproduced_fix_unvalidated"
    assert "故障重现、修复未验证" in result.rationale


@pytest.mark.asyncio
async def test_non_confirmed_base_passes_through() -> None:
    verifier = ReplayBackedVerifier(
        base=_StubBase(VulnerabilityStatus.REJECTED), replay=None,
    )
    result = await verifier.verify(_candidate(), _ctx())
    assert result.status is VulnerabilityStatus.REJECTED


@pytest.mark.asyncio
async def test_replay_rejected_overturns_rule_confirmed() -> None:
    """Independent clean rebuild + same input did NOT reproduce (or the sanitizer
    signature contradicts the CWE): the rule-layer CONFIRMED is overturned to
    REJECTED -- a caller/model claim cannot survive a failed independent replay."""
    class _ReplayRejects:
        async def verify(self, candidate, context):
            return VerificationResult(
                vulnerability_id=candidate.vulnerability_id,
                task_id=context.task_id,
                status=VulnerabilityStatus.REJECTED,
                confidence=0.9,
                rationale="clean rebuild with same input did not reproduce",
                evidence_ids=["ev-norepro"],
                metadata={},
            )

    c = _candidate()
    c.metadata["replay_context"] = {"vuln_sources": ["a.c"], "input_path": "in.bin"}
    verifier = ReplayBackedVerifier(base=_StubBase(), replay=_ReplayRejects())
    result = await verifier.verify(c, _ctx())
    assert result.status is VulnerabilityStatus.REJECTED


@pytest.mark.asyncio
async def test_replay_env_failure_is_not_confirmed_not_rejected() -> None:
    """Independent replay could not run (toolchain/sandbox): do not upgrade to
    CONFIRMED and do not reject the target; tag the verdict as a harness/env
    fault so the report never pretends the fault was re-observed."""
    class _ReplayEnvFail:
        async def verify(self, candidate, context):
            return VerificationResult(
                vulnerability_id=candidate.vulnerability_id,
                task_id=context.task_id,
                status=VulnerabilityStatus.UNCERTAIN,
                confidence=0.5,
                rationale="container toolchain unavailable",
                evidence_ids=[],
                metadata={},
            )

    c = _candidate()
    c.metadata["replay_context"] = {"vuln_sources": ["a.c"], "input_path": "in.bin"}
    verifier = ReplayBackedVerifier(base=_StubBase(), replay=_ReplayEnvFail())
    result = await verifier.verify(c, _ctx())
    assert result.status is not VulnerabilityStatus.CONFIRMED
    assert result.metadata["failure_classification"] == "harness_env_fault"
