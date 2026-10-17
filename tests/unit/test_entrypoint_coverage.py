"""Entry point coverage tests."""

from __future__ import annotations

from vulnagent.research.entrypoint_coverage import EntryPointCoverageAnalyzer


class TestEntryPointCoverage:
    def test_full_coverage(self) -> None:
        analyzer = EntryPointCoverageAnalyzer()
        cg = {"main": ("parse",), "parse": ("strcpy",), "strcpy": ()}
        result = analyzer.compute(cg, entry_points={"main"})
        assert result.coverage_pct == 100.0
        assert result.missing_entries == ()

    def test_partial_coverage(self) -> None:
        analyzer = EntryPointCoverageAnalyzer()
        cg = {"main": ("parse",), "parse": ("strcpy",), "admin": ("system",), "system": ()}
        result = analyzer.compute(cg, entry_points={"main"})
        assert result.coverage_pct < 100.0
        assert "system" in result.missing_entries
