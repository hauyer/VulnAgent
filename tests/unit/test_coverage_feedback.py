"""Coverage feedback tests."""

from __future__ import annotations

from vulnagent.research.coverage_feedback import CoverageFeedback
from vulnagent.research.hypothesis import Hypothesis


def _h(hid: str, caller: str) -> Hypothesis:
    return Hypothesis(
        hypothesis_id=hid, cwe="CWE-120", target_sink="strcpy",
        reach_chain=(caller, "strcpy"),
        falsification="if uncovered, dies",
    )


class TestCoverageFeedback:
    def test_compute_delta(self) -> None:
        cf = CoverageFeedback()
        d = cf.compute_delta({"a", "b"}, {"b", "c"}, round_id=1)
        assert "c" in d.newly_covered
        assert "a" in d.lost_coverage

    def test_reorder_newly_covered_caller_first(self) -> None:
        cf = CoverageFeedback()
        d = cf.compute_delta(set(), {"process"}, round_id=1)
        hyps = [_h("h1", "parse"), _h("h2", "process")]
        reordered = cf.reorder_hypotheses(hyps, d)
        assert reordered[0].hypothesis_id == "h2"
