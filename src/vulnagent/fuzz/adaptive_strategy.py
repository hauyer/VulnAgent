"""Stage 2: Adaptive strategy selection.

When the current fuzzing strategy stops producing new edges, switch to
another strategy (grammar / directed / concolic / LLM PoV).
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

__all__ = ["Strategy", "StrategyMetrics", "AdaptiveStrategy"]


class Strategy(Enum):
    GRAMMAR = "grammar"
    DIRECTED = "directed"
    CONCOLIC = "concolic"
    LLM_POV = "llm_pov"


@dataclass(frozen=True, slots=True)
class StrategyMetrics:
    new_edges: int
    new_crashes: int
    time_spent: int
    efficiency: float  # new_edges / time_spent


class AdaptiveStrategy:
    """Pick the most efficient strategy; switch when efficiency drops."""

    def __init__(self, min_efficiency: float = 0.1):
        self.min_efficiency = min_efficiency

    def select_strategy(self, metrics: dict[Strategy, StrategyMetrics]) -> Strategy:
        """Return the strategy with highest efficiency."""
        if not metrics:
            return Strategy.GRAMMAR
        return max(metrics.items(), key=lambda kv: kv[1].efficiency)[0]

    def should_switch(self, current: Strategy, metrics: StrategyMetrics) -> bool:
        """True if current strategy efficiency is below threshold."""
        return metrics.efficiency < self.min_efficiency
