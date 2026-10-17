"""Multi-engine fuzzing scheduler.

Coordinates libFuzzer + AFL++ + honggfuzz, dynamically allocating CPU by efficiency.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["EngineAllocation", "MultiEngineScheduler"]


@dataclass(frozen=True, slots=True)
class EngineAllocation:
    engine: str
    cpu_share: float
    efficiency: float


class MultiEngineScheduler:
    """Dynamically schedule multiple fuzzing engines."""

    ENGINES = ("libfuzzer", "aflpp", "honggfuzz")

    def __init__(self, total_cpu: int = 8):
        self.total_cpu = total_cpu

    def allocate(self, efficiencies: dict[str, float]) -> list[EngineAllocation]:
        """Allocate CPU proportional to each engine's efficiency."""
        total_eff = sum(efficiencies.values())
        if total_eff == 0:
            share = 1.0 / len(self.ENGINES)
            return [EngineAllocation(e, share, 0.0) for e in self.ENGINES]
        allocations: list[EngineAllocation] = []
        for engine in self.ENGINES:
            eff = efficiencies.get(engine, 0.0)
            share = eff / total_eff
            allocations.append(EngineAllocation(engine=engine, cpu_share=round(share, 3), efficiency=eff))
        return allocations

    def rebalance(self, current: list[EngineAllocation],
                  new_efficiencies: dict[str, float]) -> list[EngineAllocation]:
        """Re-allocate based on updated efficiency measurements."""
        return self.allocate(new_efficiencies)
