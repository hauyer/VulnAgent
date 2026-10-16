"""Stage 7: FuzzBench-caliber statistical report.

This is the SINGLE statistics implementation for arm comparisons in this
repository. It reports, for two arms (control vs treatment):

* median of each arm's metric (always, even below the n>=10 trial floor);
* failure rate of each arm, when per-run success/failure indicators are
  supplied (None when the caller did not supply them);
* Armidillo's A12 effect size and Mann-Whitney U, with the explicit test
  direction (``treatment_higher`` / ``treatment_lower`` / ``no_difference``);
* a ``backfilled`` flag: a comparison reconstructed after the fact from saved
  numbers is a backfilled summary, not a live experiment event.

n>=10 repeats per arm are required for the effect-size / U / p computation;
below that the arm comparison is reported as inconclusive (never silently
significant).
"""

from __future__ import annotations

from dataclasses import dataclass
from statistics import median

__all__ = ["StatsReport", "compare_arms"]


@dataclass(frozen=True, slots=True)
class StatsReport:
    n_per_arm: int
    a12: float
    mann_whitney_u: float
    p_value_approx: float
    significant: bool
    median_control: float | None = None
    median_treatment: float | None = None
    failure_rate_control: float | None = None
    failure_rate_treatment: float | None = None
    # treatment_higher | treatment_lower | no_difference | unknown
    direction: str = "unknown"
    # True when these numbers were reconstructed after the run ended rather
    # than measured live. Backfilled summaries are history, not events.
    backfilled: bool = False


def _failure_rate(flags: list[bool] | None, n: int) -> float | None:
    if flags is None or not flags:
        return None
    return sum(1 for f in flags if f) / len(flags)


def compare_arms(
    control: list[float],
    treatment: list[float],
    *,
    control_failed: list[bool] | None = None,
    treatment_failed: list[bool] | None = None,
    backfilled: bool = False,
) -> StatsReport:
    """Compare two arms: medians/failure rates always, effect size at n>=10.

    ``control_failed`` / ``treatment_failed`` are optional per-run success
    flags (True == the run failed); when supplied the failure rate per arm is
    reported. ``backfilled`` marks a post-hoc reconstructed comparison.
    """
    n1, n2 = len(control), len(treatment)
    med_c = median(control) if control else None
    med_t = median(treatment) if treatment else None
    fr_c = _failure_rate(control_failed, n1)
    fr_t = _failure_rate(treatment_failed, n2)

    if n1 < 10 or n2 < 10:
        direction = "unknown"
        if med_c is not None and med_t is not None:
            if med_t > med_c:
                direction = "treatment_higher"
            elif med_t < med_c:
                direction = "treatment_lower"
            else:
                direction = "no_difference"
        return StatsReport(
            n_per_arm=min(n1, n2),
            a12=0.0,
            mann_whitney_u=0.0,
            p_value_approx=1.0,
            significant=False,
            median_control=med_c,
            median_treatment=med_t,
            failure_rate_control=fr_c,
            failure_rate_treatment=fr_t,
            direction=direction,
            backfilled=backfilled,
        )

    # A12: fraction of treatment > control pairs (ties count half).
    wins = sum(1 for t in treatment for c in control if t > c)
    ties = sum(1 for t in treatment for c in control if t == c)
    a12 = (wins + 0.5 * ties) / (n1 * n2)
    # Mann-Whitney U (simplified) and a normal-approximation z.
    u = wins
    z = (u - n1 * n2 / 2) / (n1 * n2 * (n1 + n2 + 1) / 12) ** 0.5
    p = 2 * (1 - min(abs(z), 3.0) / 3.0)  # rough approximation

    if a12 > 0.5:
        direction = "treatment_higher"
    elif a12 < 0.5:
        direction = "treatment_lower"
    else:
        direction = "no_difference"

    return StatsReport(
        n_per_arm=n1,
        a12=round(a12, 3),
        mann_whitney_u=float(u),
        p_value_approx=round(p, 4),
        significant=p < 0.05,
        median_control=med_c,
        median_treatment=med_t,
        failure_rate_control=fr_c,
        failure_rate_treatment=fr_t,
        direction=direction,
        backfilled=backfilled,
    )
