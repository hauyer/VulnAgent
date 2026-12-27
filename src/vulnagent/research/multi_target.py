"""Frontier-parity upgrade: multi-target priority scheduling (deterministic).

Mirrors FuzzingBrain's priority matrix and XBOW's parallel exploit paths:
allocate a bounded budget across multiple targets so a target that is
producing results gets more budget, an exhausted target is parked, and the
same function is not re-analyzed repeatedly. This is a scheduler for the
orchestrator, not a standalone script.
"""

from __future__ import annotations

from dataclasses import dataclass, field

__all__ = ["TargetState", "Schedule", "PriorityScheduler"]


@dataclass(frozen=True, slots=True)
class TargetState:
    """Per-target state used by the priority matrix."""

    target: str
    confirmed: int = 0
    candidates: int = 0
    coverage_growth: int = 0
    budget_used_s: int = 0
    exhausted: bool = False
    analyzed_functions: tuple[str, ...] = ()

    def score(self) -> int:
        """Higher = allocate the next budget slot here."""
        if self.exhausted:
            return -1
        return (
            self.confirmed * 100
            + self.candidates * 10
            + self.coverage_growth
            - self.budget_used_s // 60
        )


@dataclass(frozen=True, slots=True)
class Schedule:
    order: tuple[str, ...]
    allocations: dict[str, int]


class PriorityScheduler:
    """Rank targets and split a fixed total budget across them."""

    def __init__(self, states: tuple[TargetState, ...]) -> None:
        self.states = states

    def ranked(self) -> tuple[TargetState, ...]:
        active = [s for s in self.states if not s.exhausted]
        return tuple(sorted(active, key=lambda s: s.score(), reverse=True))

    def plan(self, total_budget_s: int, *, min_share_s: int = 30) -> Schedule:
        """Allocate budget proportional to score; every active target gets at
        least ``min_share_s`` while the total allows. Exhausted targets get
        nothing."""
        ranked = self.ranked()
        if not ranked:
            return Schedule((), {})
        allocations = {s.target: 0 for s in self.states}
        remaining = total_budget_s
        # floor for each active target
        for s in ranked:
            share = min(min_share_s, remaining)
            allocations[s.target] += share
            remaining -= share
        # distribute the remainder by score (weighted, deterministic)
        total_score = sum(max(1, s.score()) for s in ranked)
        for s in ranked:
            if remaining <= 0:
                break
            weight = max(1, s.score()) / total_score
            extra = int(remaining * weight)
            allocations[s.target] += extra
            remaining -= extra
        # give any rounding remainder to the top target
        if remaining > 0:
            top = ranked[0].target
            allocations[top] += remaining
        order = tuple(s.target for s in ranked)
        return Schedule(order, allocations)

    def avoid_reanalysis(self, target: TargetState, function: str) -> bool:
        """True when the function was already analyzed for this target."""
        return function in target.analyzed_functions
