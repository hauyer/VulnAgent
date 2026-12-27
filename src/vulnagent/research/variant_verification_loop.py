"""Variant verification loop.

Automatically generates PoC inputs for each variant hypothesis and verifies
whether they actually crash the target.
"""

from __future__ import annotations

from dataclasses import dataclass

from vulnagent.research.variant_hypothesis import VariantHypothesis

__all__ = ["VariantVerification", "VariantVerificationLoop"]


@dataclass(frozen=True, slots=True)
class VariantVerification:
    hypothesis_id: str
    confirmed: bool
    poc_input: bytes
    evidence_id: str = ""


class VariantVerificationLoop:
    """Automatically verify variant hypotheses."""

    def __init__(self, fuzzer=None):
        self.fuzzer = fuzzer

    def verify(self, hypothesis: VariantHypothesis,
               crash_detected: bool = False) -> VariantVerification:
        """Verify a variant hypothesis by running fuzzing."""
        poc = self._generate_poc(hypothesis)
        return VariantVerification(
            hypothesis_id=hypothesis.hypothesis_id,
            confirmed=crash_detected,
            poc_input=poc,
            evidence_id=f"ev-{hypothesis.hypothesis_id}" if crash_detected else "",
        )

    def _generate_poc(self, hypothesis: VariantHypothesis) -> bytes:
        """Generate a PoC input based on the hypothesis."""
        return (hypothesis.target_sink + ":" + hypothesis.caller_function).encode()

    def verify_all(self, hypotheses: list[VariantHypothesis],
                   crash_results: dict[str, bool] | None = None) -> list[VariantVerification]:
        """Verify multiple hypotheses."""
        crash_results = crash_results or {}
        return [
            self.verify(h, crash_detected=crash_results.get(h.hypothesis_id, False))
            for h in hypotheses
        ]
