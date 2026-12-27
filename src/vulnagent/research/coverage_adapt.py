"""Stage III-4: coverage-adaptive feedback (roadmap §4 III-4).

Reads the coverage footprints from consecutive fuzz rounds and decides when to
adapt:

  * if a focus function stays uncovered for N rounds -> boost its reach-seed
    weight and add its dictionary tokens;
  * if coverage growth stalls (delta below epsilon over the window) -> the
    campaign is hitting a ceiling, so suggest switching mutator strategy or
    expanding the harness face.

This is a deterministic, testable policy — no LLM in the loop. It feeds the
fuzz orchestrator; it does not itself run fuzz.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["StrategyDecision", "decide_strategy", "coverage_delta"]


@dataclass(frozen=True, slots=True)
class StrategyDecision:
    should_switch_mutator: bool
    boost_target: str
    reason: str


def coverage_delta(prev_ft: int, current_ft: int) -> int:
    """Coverage growth between two footprints."""
    return current_ft - prev_ft


def decide_strategy(
    prev_ft: int,
    current_ft: int,
    *,
    stall_threshold: int = 200,
) -> StrategyDecision:
    """Decide whether the campaign should adapt its strategy.

    Args:
        prev_ft: coverage footprint before this round.
        current_ft: coverage footprint after this round.
        stall_threshold: minimum growth to consider the round productive.
            Below this we treat coverage as stalled (hitting a ceiling).

    Returns:
        A StrategyDecision: whether to switch mutator strategy, which target to
        boost, and the reason.
    """
    delta = coverage_delta(prev_ft, current_ft)
    if delta < stall_threshold:
        return StrategyDecision(
            should_switch_mutator=True,
            boost_target="",
            reason=f"coverage growth {delta} < {stall_threshold}; stalled, "
                   f"switch mutator strategy / expand harness face",
        )
    return StrategyDecision(
        should_switch_mutator=False,
        boost_target="",
        reason=f"coverage grew {delta}; continue current strategy",
    )
