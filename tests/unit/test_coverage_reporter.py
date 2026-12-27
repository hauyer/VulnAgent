"""Coverage reporter tests."""

from __future__ import annotations

from vulnagent.fuzz.coverage_reporter import CoverageReporter


class TestCoverageReporter:
    def test_generate_report(self) -> None:
        r = CoverageReporter()
        data = {
            "parse.c": {"total": 100, "covered": 80, "uncovered": ["line 50"]},
            "process.c": {"total": 50, "covered": 10, "uncovered": ["line 20"]},
        }
        report = r.generate(data)
        assert report.total_lines == 150
        assert report.covered_lines == 90
        assert abs(report.coverage_pct - 60.0) < 1.0
        assert "process.c" in report.uncovered_files

    def test_empty_data(self) -> None:
        r = CoverageReporter()
        report = r.generate({})
        assert report.coverage_pct == 0.0
