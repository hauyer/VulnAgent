"""Learned mutator tests."""

from __future__ import annotations

from vulnagent.fuzz.learned_mutator import LearnedMutator


class TestLearnedMutator:
    def test_record_and_score(self) -> None:
        m = LearnedMutator()
        m.record_outcome("bit_flip", "test input", new_edges=10)
        score = m.score("bit_flip", "test input")
        assert score.predicted_gain > 0

    def test_best_mutation(self) -> None:
        m = LearnedMutator()
        m.record_outcome("byte_flip", "x", new_edges=50)
        best = m.best_mutation("x")
        assert best in m.MUTATION_OPS
