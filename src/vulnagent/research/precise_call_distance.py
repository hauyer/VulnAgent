"""Precise call distance computation.

Resolves virtual function calls and indirect calls to refine the call graph.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["PreciseCallDistance"]


class PreciseCallDistance:
    """Compute refined call distances after resolving indirect calls."""

    def __init__(self, vtable_resolution: bool = True):
        self.vtable_resolution = vtable_resolution

    def refine_call_graph(self, call_graph: dict[str, tuple[str, ...]],
                          virtual_calls: dict[str, tuple[str, ...]] | None = None
                          ) -> dict[str, tuple[str, ...]]:
        """Merge virtual call resolutions into the static call graph."""
        if not self.vtable_resolution or not virtual_calls:
            return call_graph
        refined = {k: list(v) for k, v in call_graph.items()}
        for caller, targets in virtual_calls.items():
            if caller in refined:
                existing = set(refined[caller])
                for t in targets:
                    if t not in existing:
                        refined[caller].append(t)
            else:
                refined[caller] = list(targets)
        return {k: tuple(v) for k, v in refined.items()}

    def compute_distance(self, call_graph: dict[str, tuple[str, ...]],
                         from_func: str, to_func: str) -> int | None:
        """BFS shortest path from from_func to to_func."""
        if from_func == to_func:
            return 0
        visited: set[str] = set()
        queue: list[tuple[str, int]] = [(from_func, 0)]
        while queue:
            current, dist = queue.pop(0)
            if current in visited:
                continue
            visited.add(current)
            for next_func in call_graph.get(current, ()):
                if next_func == to_func:
                    return dist + 1
                if next_func not in visited:
                    queue.append((next_func, dist + 1))
        return None
