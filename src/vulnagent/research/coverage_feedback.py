"""Stage 2: Coverage feedback — reorder hypotheses by what fuzz newly covered.

After a fuzz round, functions newly covered indicate where the system is
making progress. Hypotheses whose caller was newly covered move up in priority.
"""

from __future__ import annotations

from dataclasses import dataclass

from vulnagent.research.hypothesis import Hypothesis

__all__ = ["CoverageDelta", "CoverageFeedback"]


@dataclass(frozen=True, slots=True)
class CoverageDelta:
    newly_covered: frozenset[str]
    lost_coverage: frozenset[str]
    round_id: int


class CoverageFeedback:
    """Compute coverage deltas and reorder hypotheses accordingly."""

    def compute_delta(self, before: set[str], after: set[str], round_id: int) -> CoverageDelta:
        """Compute newly covered and lost functions."""
        return CoverageDelta(
            newly_covered=frozenset(after - before),
            lost_coverage=frozenset(before - after),
            round_id=round_id,
        )

    def reorder_hypotheses(
        self, hypotheses: list[Hypothesis], delta: CoverageDelta
    ) -> list[Hypothesis]:
        """Hypotheses whose caller was newly covered move to the front."""
        def score(h: Hypothesis) -> int:
            caller = h.reach_chain[0] if h.reach_chain else ""
            return 1 if caller in delta.newly_covered else 0

        return sorted(hypotheses, key=score, reverse=True)
