"""P1-5: research -> contracts adapter tests."""

from __future__ import annotations

from pathlib import Path

from vulnagent.contracts import EvidenceType, VulnerabilityStatus
from vulnagent.verification.candidate_adapter import (
    evidence_items_to_contracts,
    result_to_candidate,
)
from vulnagent.verification.behavior_regression import LegalSampleSpec
from vulnagent.verification.replay_job import sha256_hex_prefix
from vulnagent.research.hypothesis import Hypothesis
from vulnagent.research.reflexion_loop import HypothesisResult


def _h() -> Hypothesis:
    return Hypothesis(
        hypothesis_id="h-1", cwe="CWE-120", target_sink="strcpy",
        reach_chain=("parse", "strcpy"),
        callsite="cJSON.c:120",
        falsification="if uncovered, dies",
    )


class TestCandidateAdapter:
    def test_confirmed_becomes_candidate_not_confirmed(self) -> None:
        res = HypothesisResult("h-1", "confirmed_candidate", "sink covered + crash", True, True)
        cand = result_to_candidate(_h(), res, task_id="t1", target_id="cjson")
        assert cand is not None
        assert cand.status == VulnerabilityStatus.CANDIDATE  # NOT confirmed
        assert cand.cwe_id == "CWE-120"

    def test_callsite_derives_concrete_location(self) -> None:
        """A confirmed result must carry a file locator, never file_path=None."""
        res = HypothesisResult("h-1", "confirmed_candidate", "covered", True, True)
        cand = result_to_candidate(_h(), res, task_id="t1", target_id="cjson")
        assert cand is not None
        assert cand.location is not None
        assert cand.location.file_path == "cJSON.c"
        assert cand.location.line_start == 120

    def test_missing_file_locator_drops_candidate(self) -> None:
        """No location_file and no callsite -> no candidate (not file_path=None)."""
        no_locator = Hypothesis(
            hypothesis_id="h-1", cwe="CWE-120", target_sink="strcpy",
            reach_chain=("parse", "strcpy"),
            falsification="if uncovered, dies",
        )
        res = HypothesisResult("h-1", "confirmed_candidate", "covered", True, True)
        assert result_to_candidate(
            no_locator, res, task_id="t1", target_id="cjson",
        ) is None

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

    def test_replay_job_carries_legal_samples_and_oracles(self, tmp_path: Path) -> None:
        """Stage C: the reflexion ReplayJob producer threads the same
        BehaviorRegressionSpec + behavior_oracles as the crash-manifest chain,
        so neither producer drops the legal regression gate."""
        vuln = tmp_path / "vuln.c"
        fix = tmp_path / "fix.c"
        inp = tmp_path / "trigger.bin"
        legal = tmp_path / "legal.bin"
        vuln.write_text("int v(void){return 0;}", encoding="utf-8")
        fix.write_text("int f(void){return 42;}", encoding="utf-8")
        inp.write_bytes(b"\x00\x29\x16\x00")
        legal.write_bytes(b"legal payload")
        res = HypothesisResult("h-1", "confirmed_candidate", "covered", True, True)
        cand = result_to_candidate(
            _h(), res, task_id="t1", target_id="cjson",
            vuln_sources=[str(vuln)], fixed_sources=[str(fix)],
            fixed_commit="fix-1", input_path=str(inp),
            expected_signature="heap-buffer-overflow",
            expected_location="vuln.c:42", expected_access="write",
            legal_samples=[LegalSampleSpec(
                path=str(legal), expected_behavior="clean_exit",
                oracle={"oracle_type": "exit_code", "allowed_codes": [0]},
                required=True,
            )],
            behavior_oracles=[{"oracle_type": "exit_code", "allowed_codes": [0]}],
        )
        assert cand is not None
        ctx = cand.metadata["replay_context"]
        assert ctx["legal_inputs"] == [str(legal)]
        ident0 = ctx["legal_inputs_identity"][0]
        assert ident0["required"] is True
        assert ident0["oracle"] == {"oracle_type": "exit_code", "allowed_codes": [0]}
        assert ident0["sha256"] == sha256_hex_prefix(legal)
        assert ctx["behavior_oracles"] == [
            {"oracle_type": "exit_code", "allowed_codes": [0]}]
