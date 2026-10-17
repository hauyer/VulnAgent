"""Stage VI-x: evidence-chain completeness gate tests."""

from __future__ import annotations

from vulnagent.research.evidence_completeness import check_cluster_completeness


class TestEvidenceCompleteness:
    def test_complete_when_all_anchors_present(self) -> None:
        r = check_cluster_completeness(
            {"CRASH_LOG", "STACK_TRACE", "FUZZ_INPUT"}, reproducible=True
        )
        assert r.complete is True
        assert r.missing == ()

    def test_missing_anchor_blocks(self) -> None:
        r = check_cluster_completeness(
            {"CRASH_LOG", "STACK_TRACE"}, reproducible=True
        )
        assert r.complete is False
        assert "FUZZ_INPUT" in r.missing

    def test_unreproducible_blocks(self) -> None:
        r = check_cluster_completeness(
            {"CRASH_LOG", "STACK_TRACE", "FUZZ_INPUT"}, reproducible=False
        )
        assert r.complete is False
        assert "reproducibility" in r.missing

    def test_reasoning_summary_not_counted(self) -> None:
        r = check_cluster_completeness(
            {"CRASH_LOG", "STACK_TRACE", "FUZZ_INPUT", "MODEL_REASONING_SUMMARY"},
            reproducible=True,
        )
        # MODEL_REASONING_SUMMARY is auxiliary; the anchors are what matter.
        assert r.complete is True
