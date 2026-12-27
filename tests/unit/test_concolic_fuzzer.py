"""Concolic fuzzer tests."""

from __future__ import annotations

import pytest

from vulnagent.fuzz.concolic_fuzzer import ConcolicFuzzer


class TestConcolicFuzzer:
    def test_mock_solve_produces_input(self) -> None:
        c = ConcolicFuzzer(mock=True)
        r = c.solve_branch("input", "branch_1")
        assert r.constraint_solved is True
        assert r.new_input is not None
        assert "branch_1" in r.new_input

    def test_hybrid_step_returns_input(self) -> None:
        c = ConcolicFuzzer(mock=True)
        result = c.hybrid_step("seed", "hard_branch")
        assert result is not None
        assert "hard_branch" in result

    def test_real_mode_raises(self) -> None:
        c = ConcolicFuzzer(mock=False)
        with pytest.raises(NotImplementedError):
            c.solve_branch("x", "y")
