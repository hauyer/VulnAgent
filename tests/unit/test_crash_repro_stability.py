"""Stage V-x: crash reproducibility stability tests."""

from __future__ import annotations

from vulnagent.research.crash_repro_stability import assess_stability


class TestReproStability:
    def test_high_rate_is_reproducible(self) -> None:
        s = assess_stability("c-0", [True, True, True, True, True])
        assert s.stable is True
        assert s.verdict == "reproducible"
        assert s.crash_rate == 1.0

    def test_low_rate_is_uncertain(self) -> None:
        s = assess_stability("c-1", [True, False, False, False, False])
        assert s.stable is False
        assert s.verdict == "uncertain"
        assert s.crash_rate == 0.2

    def test_empty_runs_is_uncertain(self) -> None:
        s = assess_stability("c-2", [])
        assert s.runs == 0
        assert s.verdict == "uncertain"

    def test_threshold_boundary(self) -> None:
        # 9/10 = 0.9 >= 0.8 -> reproducible
        s = assess_stability("c-3", [True] * 9 + [False])
        assert s.stable is True
