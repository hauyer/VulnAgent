"""Harness tuner tests."""

from __future__ import annotations

from vulnagent.fuzz.harness_tuner import HarnessTuner


class TestHarnessTuner:
    def test_improvement_with_switch(self) -> None:
        tuner = HarnessTuner()
        r = tuner.tune("switch(type) { case 1: ... }", original_edges=100)
        assert r.tuned_edges > r.original_edges
        assert r.improvement_pct > 0

    def test_no_improvement_simple(self) -> None:
        tuner = HarnessTuner()
        r = tuner.tune("parse(data)", original_edges=100, target_edges=0)
        assert r.tuned_edges == 100
