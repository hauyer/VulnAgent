"""Long-haul runner tests."""

from __future__ import annotations

from vulnagent.runtime.longhaul_runner import LonghaulRunner


class TestLonghaulRunner:
    def test_runs_n_experiments(self) -> None:
        runner = LonghaulRunner(n_runs=10)
        report = runner.run()
        assert len(report.control_runs) == 10
        assert len(report.treatment_runs) == 10

    def test_generates_stats(self) -> None:
        runner = LonghaulRunner(n_runs=10)
        report = runner.run()
        assert report.stats.n_per_arm == 10
        assert report.stats.a12 > 0
