"""Variant verification loop tests."""

from __future__ import annotations

from vulnagent.research.variant_hypothesis import VariantHypothesis
from vulnagent.research.variant_verification_loop import VariantVerificationLoop


def _h(hid: str) -> VariantHypothesis:
    return VariantHypothesis(
        hypothesis_id=hid, derived_from_commit="pat-abc",
        target_sink="strcpy", caller_function="parse",
        missing_check="boundary", reach_chain=("parse", "strcpy"), confidence=0.5,
    )


class TestVariantVerificationLoop:
    def test_verify_confirmed_crash(self) -> None:
        loop = VariantVerificationLoop()
        result = loop.verify(_h("h-1"), crash_detected=True)
        assert result.confirmed is True
        assert result.evidence_id

    def test_verify_no_crash(self) -> None:
        loop = VariantVerificationLoop()
        result = loop.verify(_h("h-2"), crash_detected=False)
        assert result.confirmed is False
        assert result.evidence_id == ""

    def test_verify_all(self) -> None:
        loop = VariantVerificationLoop()
        hyps = [_h("h-1"), _h("h-2")]
        results = loop.verify_all(hyps, crash_results={"h-1": True})
        assert results[0].confirmed is True
        assert results[1].confirmed is False
