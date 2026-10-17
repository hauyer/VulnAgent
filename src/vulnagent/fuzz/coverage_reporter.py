"""Coverage report generator.

Parses clang coverage data and generates structured reports.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["CoverageReport", "CoverageReporter"]


@dataclass(frozen=True, slots=True)
class CoverageReport:
    total_lines: int
    covered_lines: int
    coverage_pct: float
    uncovered_files: tuple[str, ...]


class CoverageReporter:
    """Generate coverage reports from clang coverage data."""

    def generate(self, coverage_data: dict[str, dict]) -> CoverageReport:
        """Parse coverage data and produce a report.

        coverage_data format: {filename: {total: int, covered: int, uncovered: list[str]}}
        """
        total = sum(v.get("total", 0) for v in coverage_data.values())
        covered = sum(v.get("covered", 0) for v in coverage_data.values())
        pct = (covered / total * 100) if total > 0 else 0.0
        uncovered_files = tuple(
            f for f, v in coverage_data.items()
            if v.get("covered", 0) < v.get("total", 0)
        )
        return CoverageReport(
            total_lines=total,
            covered_lines=covered,
            coverage_pct=round(pct, 1),
            uncovered_files=uncovered_files,
        )
