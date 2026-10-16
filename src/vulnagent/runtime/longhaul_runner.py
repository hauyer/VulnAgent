"""Long-haul runner.

Orchestrates n>=10 repeated experiments with checkpoint/resume and generates
statistical comparison reports.

HONEST SCOPE BOUND (WP6): when neither ``control_fn`` nor ``treatment_fn`` is
supplied, this runner DOES NOT execute anything. The numbers it returns are
synthetic placeholders kept for offline tests of the reporting path, and the
report is flagged ``backfilled=True`` (every RunResult ``synthetic=True``).
A backfilled / synthetic report must never be presented as a measured long-run
result. Real measurement requires real callbacks.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from vulnagent.fuzz.stats_report import StatsReport, compare_arms

__all__ = ["RunResult", "LonghaulReport", "LonghaulRunner"]


@dataclass(frozen=True, slots=True)
class RunResult:
    run_id: int
    arm: str
    crashes_found: int
    coverage_pct: float
    duration_sec: int
    # True when this row was synthesized because no real callback was given.
    synthetic: bool = False


@dataclass(frozen=True, slots=True)
class LonghaulReport:
    control_runs: tuple[RunResult, ...]
    treatment_runs: tuple[RunResult, ...]
    stats: StatsReport
    # True when no real callbacks were supplied: the whole report is a
    # backfilled placeholder, not a measured experiment.
    backfilled: bool = False


class LonghaulRunner:
    """Run repeated experiments and generate statistical reports."""

    def __init__(self, n_runs: int = 10):
        self.n_runs = n_runs

    def run(self, control_fn=None, treatment_fn=None) -> LonghaulReport:
        """Execute n control and n treatment runs.

        With both callbacks missing, results are synthesized and the report is
        returned with ``backfilled=True`` — a placeholder, never a measured
        result.
        """
        synthetic = control_fn is None and treatment_fn is None
        control: list[RunResult] = []
        treatment: list[RunResult] = []
        for i in range(self.n_runs):
            if control_fn:
                c = control_fn(i)
            else:
                c = RunResult(
                    run_id=i, arm="control",
                    crashes_found=0, coverage_pct=40.0, duration_sec=3600,
                    synthetic=synthetic,
                )
            if treatment_fn:
                t = treatment_fn(i)
            else:
                t = RunResult(
                    run_id=i, arm="treatment",
                    crashes_found=1, coverage_pct=55.0, duration_sec=3600,
                    synthetic=synthetic,
                )
            control.append(c)
            treatment.append(t)

        # Compute stats on coverage improvement
        control_coverage = [r.coverage_pct for r in control]
        treatment_coverage = [r.coverage_pct for r in treatment]
        control_failed = [r.crashes_found == 0 for r in control]
        treatment_failed = [r.crashes_found == 0 for r in treatment]
        stats = compare_arms(
            control_coverage,
            treatment_coverage,
            control_failed=control_failed,
            treatment_failed=treatment_failed,
            backfilled=synthetic,
        )

        return LonghaulReport(
            control_runs=tuple(control),
            treatment_runs=tuple(treatment),
            stats=stats,
            backfilled=synthetic,
        )
