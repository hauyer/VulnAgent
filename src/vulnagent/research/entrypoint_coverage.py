"""Entry point coverage analysis.

Computes what fraction of dangerous call sites are reachable from current
entry points, and suggests missing high-value entries.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["EntryPointCoverage", "EntryPointCoverageAnalyzer"]


@dataclass(frozen=True, slots=True)
class EntryPointCoverage:
    total_dangerous_sinks: int
    covered_sinks: int
    coverage_pct: float
    missing_entries: tuple[str, ...]


class EntryPointCoverageAnalyzer:
    """Analyze entry point coverage of dangerous sinks."""

    DANGEROUS = {"strcpy", "sprintf", "memcpy", "system", "gets", "strcat", "scanf"}

    def compute(self, call_graph: dict[str, tuple[str, ...]],
                entry_points: set[str]) -> EntryPointCoverage:
        """Compute coverage of dangerous sinks from given entry points."""
        # Find all dangerous sinks in the graph
        all_sinks: set[str] = set()
        for callees in call_graph.values():
            for c in callees:
                if c in self.DANGEROUS:
                    all_sinks.add(c)

        # Find which sinks are reachable from entry points
        covered: set[str] = set()
        for ep in entry_points:
            visited: set[str] = set()
            queue: list[str] = [ep]
            while queue:
                current = queue.pop(0)
                if current in visited:
                    continue
                visited.add(current)
                for next_func in call_graph.get(current, ()):
                    if next_func in self.DANGEROUS:
                        covered.add(next_func)
                    if next_func not in visited:
                        queue.append(next_func)

        total = len(all_sinks)
        missing = all_sinks - covered
        pct = (len(covered) / total * 100) if total > 0 else 0.0
        return EntryPointCoverage(
            total_dangerous_sinks=total,
            covered_sinks=len(covered),
            coverage_pct=round(pct, 1),
            missing_entries=tuple(sorted(missing)),
        )
