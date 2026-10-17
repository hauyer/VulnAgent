"""Stage IV-2 (P0-3 corrected): Reflexion loop tests.

Key correction (roadmap 2026-10-14 P0-3): "never covered" must be
``not_observed``, never ``falsified``; a Mock must never produce a verdict; a
harness that does not call the target API marks the hypothesis untestable.
"""

from __future__ import annotations

from vulnagent.research.hypothesis import Hypothesis
from vulnagent.research.reflexion_loop import FuzzOutcome, run_reflexion


def _h(hid: str = "h-1") -> Hypothesis:
    return Hypothesis(
        hypothesis_id=hid,
        cwe="CWE-120",
        target_sink="strcpy",
        reach_chain=("main", "parse", "strcpy"),
        falsification="if strcpy uncovered after budget, dies",
    )


class TestReflexionLoop:
    def test_covered_crash_consistent_is_confirmed(self) -> None:
        res = run_reflexion(_h(), lambda seed: FuzzOutcome(True, True))
        assert res.status == "confirmed_candidate"

    def test_covered_crash_inconsistent_is_not_observed(self) -> None:
        res = run_reflexion(
            _h(), lambda seed: FuzzOutcome(True, True, fault_consistent=False)
        )
        assert res.status == "not_observed"

    def test_never_covered_is_not_observed_not_falsified(self) -> None:
        res = run_reflexion(_h(), lambda seed: FuzzOutcome(False, False))
        assert res.status == "not_observed"
        assert res.status != "falsified"

    def test_covered_no_crash_is_closed_unresolved(self) -> None:
        res = run_reflexion(_h(), lambda seed: FuzzOutcome(True, False))
        assert res.status == "closed_unresolved"

    def test_simulated_mock_produces_no_verdict(self) -> None:
        res = run_reflexion(
            _h(), lambda seed: FuzzOutcome(True, True, source="simulated")
        )
        assert res.status == "simulated"
        assert res.simulated is True

    def test_harness_not_calling_target_is_untestable(self) -> None:
        res = run_reflexion(
            _h(), lambda seed: FuzzOutcome(False, False, harness_calls_target=False)
        )
        assert res.status == "untestable"
