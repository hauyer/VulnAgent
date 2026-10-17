"""Variant risk scorer tests."""

from __future__ import annotations

from vulnagent.research.variant_hypothesis import VariantHypothesis
from vulnagent.research.variant_risk_scorer import VariantRiskScorer


def _h(hid: str) -> VariantHypothesis:
    return VariantHypothesis(
        hypothesis_id=hid, derived_from_commit="pat-abc",
        target_sink="strcpy", caller_function="parse",
        missing_check="boundary", reach_chain=("parse", "strcpy"), confidence=0.5,
    )


class TestVariantRiskScorer:
    def test_score_high_risk(self) -> None:
        scorer = VariantRiskScorer()
        score = scorer.score(_h("h-1"), call_frequency=10, input_controllability=0.9, historical_rate=0.5)
        assert score.score > 0.5

    def test_rank_orders_by_score(self) -> None:
        scorer = VariantRiskScorer()
        hyps = [_h("h-low"), _h("h-high")]
        metrics = {
            "h-high": {"call_frequency": 10, "input_controllability": 0.9, "historical_rate": 0.5},
            "h-low": {"call_frequency": 1, "input_controllability": 0.1, "historical_rate": 0.01},
        }
        ranked = scorer.rank(hyps, metrics)
        assert ranked[0].hypothesis_id == "h-high"
        assert ranked[0].score > ranked[1].score
