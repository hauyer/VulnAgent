"""Variant risk scorer.

Scores variant hypotheses by call frequency, input controllability,
and historical vulnerability rate.
"""

from __future__ import annotations

from dataclasses import dataclass

from vulnagent.research.variant_hypothesis import VariantHypothesis

__all__ = ["VariantRiskScore", "VariantRiskScorer"]


@dataclass(frozen=True, slots=True)
class VariantRiskScore:
    hypothesis_id: str
    score: float
    factors: dict[str, float]


class VariantRiskScorer:
    """Score and rank variant hypotheses by risk."""

    def score(self, hypothesis: VariantHypothesis,
              call_frequency: int = 1, input_controllability: float = 0.5,
              historical_rate: float = 0.1) -> VariantRiskScore:
        """Compute a risk score for a variant hypothesis."""
        freq_score = min(call_frequency / 10.0, 1.0)
        score = 0.3 * freq_score + 0.4 * input_controllability + 0.3 * historical_rate
        return VariantRiskScore(
            hypothesis_id=hypothesis.hypothesis_id,
            score=round(score, 3),
            factors={
                "call_frequency": freq_score,
                "input_controllability": input_controllability,
                "historical_rate": historical_rate,
            },
        )

    def rank(self, hypotheses: list[VariantHypothesis],
             metrics: dict[str, dict] | None = None) -> list[VariantRiskScore]:
        """Score and sort hypotheses by risk (highest first)."""
        metrics = metrics or {}
        scores = []
        for h in hypotheses:
            m = metrics.get(h.hypothesis_id, {})
            scores.append(self.score(
                h,
                call_frequency=m.get("call_frequency", 1),
                input_controllability=m.get("input_controllability", 0.5),
                historical_rate=m.get("historical_rate", 0.1),
            ))
        return sorted(scores, key=lambda s: s.score, reverse=True)
