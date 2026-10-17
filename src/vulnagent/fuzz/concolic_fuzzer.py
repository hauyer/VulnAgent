"""Stage 1: Concolic / hybrid fuzzing (SymCC-style).

When fuzzing gets stuck on a hard-to-reach branch, concolic execution takes
over: symbolically execute the target, solve the branch constraint with an
SMT solver, and produce an input that crosses the branch.

Real SymCC requires a clang-based build environment. This module provides
the scheduling interface + a mock solver so the loop is testable locally.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["ConcolicResult", "ConcolicFuzzer"]


@dataclass(frozen=True, slots=True)
class ConcolicResult:
    constraint_solved: bool
    new_input: str | None
    uncovered_branch: str
    solver_time_ms: int


class ConcolicFuzzer:
    """Hybrid fuzzing: solve stuck branches with concolic execution."""

    def __init__(self, symcc_path: str = "symcc", mock: bool = True):
        self.symcc_path = symcc_path
        self.mock = mock

    def solve_branch(self, input_data: str, target_branch: str) -> ConcolicResult:
        """Solve the constraint to reach target_branch.

        Mock mode returns a deterministic near-input. Real mode invokes SymCC
        and parses SMT output.
        """
        if self.mock:
            return self._mock_solve(input_data, target_branch)
        # Real path: invoke SymCC on the target binary with input_data,
        # extract the branch condition, call an SMT solver (z3), return
        # the solved input. Not executed in unit tests.
        raise NotImplementedError(
            "Real SymCC path requires a clang/SymCC build environment; "
            "use mock=True for local testing."
        )

    def hybrid_step(self, fuzz_input: str, stuck_branch: str) -> str | None:
        """When fuzz gets stuck, concolic intervenes."""
        result = self.solve_branch(fuzz_input, stuck_branch)
        return result.new_input if result.constraint_solved else None

    def _mock_solve(self, input_data: str, branch: str) -> ConcolicResult:
        """Mock solver: appends a branch-specific suffix."""
        solved = f"{input_data}#solved:{branch}"
        return ConcolicResult(
            constraint_solved=True,
            new_input=solved,
            uncovered_branch=branch,
            solver_time_ms=5,
        )
