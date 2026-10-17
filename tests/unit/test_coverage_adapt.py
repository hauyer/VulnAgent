"""Stage III-4: coverage-adaptive feedback tests."""

from __future__ import annotations

from vulnagent.research.coverage_adapt import coverage_delta, decide_strategy


class TestCoverageAdapt:
    def test_growing_coverage_continues(self) -> None:
        d = decide_strategy(30000, 37000)
        assert d.should_switch_mutator is False
        assert "grew" in d.reason

    def test_stalled_coverage_suggests_switch(self) -> None:
        d = decide_strategy(37000, 37100, stall_threshold=200)
        assert d.should_switch_mutator is True
        assert "stalled" in d.reason

    def test_delta_computed(self) -> None:
        assert coverage_delta(30000, 37270) == 7270
