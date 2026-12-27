"""Feedback loop tests."""

from __future__ import annotations

from vulnagent.fuzz.directed_fuzzer import FuzzSeed
from vulnagent.fuzz.feedback_loop import FeedbackLoop, NearSolution


class TestFeedbackLoop:
    def test_collect_near_solutions(self) -> None:
        fl = FeedbackLoop()
        fl.collect_near_solutions([
            NearSolution("input-a", "parse", "no crash"),
            NearSolution("input-b", "process", "no crash"),
        ])
        assert len(fl.corpus) == 2
        assert all(s.source.startswith("feedback:") for s in fl.corpus)

    def test_dedup(self) -> None:
        fl = FeedbackLoop([FuzzSeed("dup", source="grammar")])
        fl.collect_near_solutions([NearSolution("dup", "parse", "x")])
        assert sum(1 for s in fl.corpus if s.text == "dup") == 1

    def test_prioritize(self) -> None:
        fl = FeedbackLoop()
        fl.collect_near_solutions([
            NearSolution("a", "parse", "x"),
            NearSolution("b", "process", "x"),
        ])
        ranked = fl.prioritize_near_solutions()
        assert len(ranked) == 2
