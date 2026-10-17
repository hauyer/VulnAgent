"""P1-5: research -> contracts adapter tests."""

from __future__ import annotations

from vulnagent.contracts import EvidenceType, VulnerabilityStatus
from vulnagent.verification.candidate_adapter import (
    evidence_items_to_contracts,
    result_to_candidate,
)
from vulnagent.research.hypothesis import Hypothesis
from vulnagent.research.reflexion_loop import HypothesisResult


def _h() -> Hypothesis:
    return Hypothesis(
        hypothesis_id="h-1", cwe="CWE-120", target_sink="strcpy",
        reach_chain=("parse", "strcpy"),
        falsification="if uncovered, dies",
    )


class TestCandidateAdapter:
    def test_confirmed_becomes_candidate_not_confirmed(self) -> None:
        res = HypothesisResult("h-1", "confirmed_candidate", "sink covered + crash", True, True)
        cand = result_to_candidate(_h(), res, task_id="t1", target_id="cjson")
        assert cand is not None
        assert cand.status == VulnerabilityStatus.CANDIDATE  # NOT confirmed
        assert cand.cwe_id == "CWE-120"

    def test_not_observed_no_candidate(self) -> None:
        res = HypothesisResult("h-1", "not_observed", "under-observation", False, False)
        assert result_to_candidate(_h(), res, task_id="t1", target_id="cjson") is None

    def test_simulated_no_candidate(self) -> None:
        res = HypothesisResult("h-1", "simulated", "mock", False, False, simulated=True)
        assert result_to_candidate(_h(), res, task_id="t1", target_id="cjson") is None

    def test_evidence_items_to_contracts(self) -> None:
        ev = evidence_items_to_contracts(
            [(EvidenceType.CRASH_LOG, "asan report", {"exit": 1}),
             (EvidenceType.STACK_TRACE, "#0 strcpy", {"frames": 1})],
            task_id="t1",
        )
        assert len(ev) == 2
        assert ev[0].evidence_type == EvidenceType.CRASH_LOG
