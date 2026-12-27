"""Stage 1: Directed fuzzing executor with call-graph distance.

Assigns fuzz energy based on how close a seed's reached function is to the
target sink — closer functions get more energy, following ATLANTIS's directed
fuzzing approach.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass

from vulnagent.research.program_model import ProgramMap

__all__ = ["FuzzSeed", "DirectedConfig", "DirectedFuzzer"]


@dataclass(frozen=True, slots=True)
class FuzzSeed:
    text: str
    energy: float = 1.0
    distance: int = -1  # -1 = unknown
    source: str = "grammar"


@dataclass(frozen=True, slots=True)
class DirectedConfig:
    target_sink: str
    max_distance: int = 10
    base_energy: float = 1.0
    distance_decay: float = 0.7


class DirectedFuzzer:
    """Directed fuzzer: rank seeds by distance-to-sink energy."""

    def __init__(self, program_map: ProgramMap, config: DirectedConfig):
        self.pm = program_map
        self.config = config
        self._distances = self._compute_distances()

    def _compute_distances(self) -> dict[str, int]:
        """BFS: distance from each function to target_sink (reverse graph)."""
        sink = self.config.target_sink
        dist: dict[str, int] = {sink: 0}
        queue: deque[str] = deque([sink])
        # Reverse graph: callee -> callers
        reverse: dict[str, list[str]] = {}
        for caller, callees in self.pm.call_graph.items():
            for c in callees:
                reverse.setdefault(c, []).append(caller)
        while queue:
            node = queue.popleft()
            d = dist[node]
            if d >= self.config.max_distance:
                continue
            for caller in reverse.get(node, []):
                if caller not in dist:
                    dist[caller] = d + 1
                    queue.append(caller)
        return dist

    def distance_to_sink(self, function_name: str) -> int:
        """Shortest call-graph distance from function to target sink."""
        return self._distances.get(function_name, -1)

    def assign_energy(self, seed_text: str, reached_function: str) -> FuzzSeed:
        """Build a FuzzSeed with energy based on distance."""
        d = self.distance_to_sink(reached_function)
        if d < 0:
            energy = 0.0
        else:
            energy = self.config.base_energy * (self.config.distance_decay ** d)
        return FuzzSeed(text=seed_text, energy=energy, distance=d)

    def rank_seeds(self, seeds: list[FuzzSeed]) -> list[FuzzSeed]:
        """Rank seeds by energy descending."""
        return sorted(seeds, key=lambda s: s.energy, reverse=True)
