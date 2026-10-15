"""Tests for ``vulnagent.research.candidate_intake``.

Pins the two-stage split:
  * ``suggest_hypotheses`` never emits CONFIRMED;
  * ``critical_review`` may reject (REJECTED) but never promotes to CONFIRMED,
    and a rejection requires a citable file:line.
"""

from __future__ import annotations

import pytest

from vulnagent.contracts.vulnerability import (
    VulnerabilityCandidate,
    VulnerabilityLocation,
    VulnerabilityStatus,
)
from vulnagent.research import candidate_intake
from vulnagent.research.candidate_intake import (
    REVIEW_NEEDS_VERIFICATION,
    REVIEW_REJECTED_NO_VULN,
)
from vulnagent.research.run_observation import RunObservation


def _candidate(
    *, file_path: str | None = "src/parse.c", line: int | None = 42
) -> VulnerabilityCandidate:
    loc = VulnerabilityLocation(file_path=file_path, line_start=line)
    return VulnerabilityCandidate(
        vulnerability_id="v-1",
        task_id="t-1",
        title="maybe overflow",
        vulnerability_type="buffer_overflow",
        description="hypothetical",
        target_id="libyaml",
        location=loc,
        source_agent="discovery",
        confidence=0.6,
        evidence_ids=["ev-1"],
    )


# -- suggest_hypotheses ----------------------------------------------------


def test_suggest_emits_candidate_not_confirmed_on_target_fault() -> None:
    obs = RunObservation(
        entry_reached=True,
        callsite_reached=True,
        target_fault=True,
        observed_stack=("#0 memcpy",),
        evidence_refs=("src/parse.c:42#abc",),
    )
    hyps = candidate_intake.suggest_hypotheses(obs, task_id="t-1")
    assert len(hyps) == 1
    assert hyps[0].status == VulnerabilityStatus.CANDIDATE.value
    assert hyps[0].status != VulnerabilityStatus.CONFIRMED.value
    assert hyps[0].location_hint == "src/parse.c:42"


def test_suggest_returns_empty_when_no_target_fault() -> None:
    obs = RunObservation(
        entry_reached=True,
        callsite_reached=True,
        target_fault=False,
        evidence_refs=("src/parse.c:42",),
    )
    assert candidate_intake.suggest_hypotheses(obs, task_id="t-1") == []


def test_suggest_returns_empty_when_callsite_not_reached() -> None:
    obs = RunObservation(
        entry_reached=True,
        callsite_reached=False,
        target_fault=True,
        evidence_refs=("src/parse.c:42",),
    )
    assert candidate_intake.suggest_hypotheses(obs, task_id="t-1") == []


# -- critical_review ---------------------------------------------------------


def test_critical_review_can_reject_with_citable_location() -> None:
    cand = _candidate(file_path="src/parse.c", line=42)
    review = candidate_intake.critical_review(cand, claim_no_vuln=True)
    assert review.verdict == REVIEW_REJECTED_NO_VULN
    assert review.cited_location == "src/parse.c:42"


def test_critical_review_never_returns_confirmed() -> None:
    cand = _candidate()
    review = candidate_intake.critical_review(cand, claim_no_vuln=False)
    assert review.verdict != VulnerabilityStatus.CONFIRMED.value
    # Even when the caller claims no vuln, verdict can only be rejected or
    # needs-verification -- never confirmed.
    review2 = candidate_intake.critical_review(cand, claim_no_vuln=True)
    assert review2.verdict != VulnerabilityStatus.CONFIRMED.value


def test_rejection_refused_without_citable_file_line() -> None:
    cand = _candidate(file_path=None, line=None)
    review = candidate_intake.critical_review(cand, claim_no_vuln=True)
    # No citable location -> cannot reject; stays needs_verification.
    assert review.verdict == REVIEW_NEEDS_VERIFICATION
    assert review.cited_location == ""
    assert "refused" in review.reasoning


def test_review_without_no_vuln_claim_sends_to_verification() -> None:
    cand = _candidate()
    review = candidate_intake.critical_review(cand, claim_no_vuln=False)
    assert review.verdict == REVIEW_NEEDS_VERIFICATION
    assert review.cited_location == "src/parse.c:42"
