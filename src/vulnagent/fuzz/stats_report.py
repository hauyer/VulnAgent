"""FuzzBench-caliber statistical comparison (the SINGLE authoritative implementation).

This module is the only place arm-comparison statistics are computed in this
repository. ``experiments/research/fuzz_stats.py`` is a thin forwarder onto
these functions; no second hand-rolled z / p approximation may be added.

Design contract (W8):

* Independent arms use ``compare_arms`` -> two-sided
  :func:`scipy.stats.mannwhitneyu` (scipy chooses exact vs. asymptotic and
  applies tie / continuity corrections) plus the exact Vargha-Delaney A12
  effect size computed from the same pairwise definition.
* Matched / repeated-measure designs use ``compare_paired`` ->
  :func:`scipy.stats.wilcoxon`. Do NOT feed paired rows into ``compare_arms``.
* p is always clamped to ``[0, 1]``. The old ``2*(1-min(|z|,3)/3)`` formula
  (which produced p=2 at z=0) is gone.
* Below the per-arm trial floor (``n < 10``) or on empty arms the effect size
  and p are reported as **None** with ``computable=False`` -- never 0.0, which
  would silently read as "the treatment is clearly worse". Medians, failure
  rates and a median-driven direction are still reported as descriptive
  numbers.
* ``direction`` is derived from A12 once it is computed (never by flipping the
  test tail after seeing the result); ``significant`` uses only the two-sided p.

Independence semantics (callers must read this):
  One value here == one *independent* experimental unit (e.g. the final
  coverage ``ft`` of one independently-seeded fuzz campaign). The multiple
  episodes / iterations inside a single campaign are NOT independent repeats
  and must not be appended as separate rows. This function deliberately does
  no per-episode aggregation; the caller is responsible for collapsing a
  campaign to one number before comparing arms.
"""

from __future__ import annotations

from dataclasses import dataclass
from math import isnan
from statistics import median

__all__ = ["StatsReport", "compare_arms", "compare_paired", "a12_effect_size"]

# FuzzBench-style floor: a per-arm comparison is only treated as a real test
# when each arm has at least this many *independent* repeats.
MIN_PER_ARM = 10

try:  # scipy is a declared (main) dependency; guard only for stripped installs.
    from scipy import stats as _sp_stats

    _SCIPY_AVAILABLE = True
except Exception:  # pragma: no cover - defensive; see pyproject dependencies
    _sp_stats = None  # type: ignore[assignment]
    _SCIPY_AVAILABLE = False


@dataclass(frozen=True, slots=True)
class StatsReport:
    """Result of an arm comparison.

    ``a12`` / ``mann_whitney_u`` / ``p_value_approx`` / ``a12_ci`` are ``None``
    unless ``computable`` is True (n >= MIN_PER_ARM per arm, both arms non-empty,
    scipy importable). ``computable=False`` means "exploratory / underpowered /
    not run", which is distinct from a computed p of 1.0 ("no detectable
    difference").
    """

    n_per_arm: int
    a12: float | None
    mann_whitney_u: float | None
    p_value_approx: float | None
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
    # True iff the effect-size / U / p test was actually computed.
    computable: bool = False
    # 95% percentile-bootstrap CI for A12 (independent arms only); None when
    # underpowered, paired, or scipy unavailable.
    a12_ci: tuple[float, float] | None = None
    # Median(treatment - control), populated ONLY by compare_paired.
    median_difference: float | None = None


def _failure_rate(flags: list[bool] | None, n: int) -> float | None:
    if flags is None or not flags:
        return None
    return sum(1 for f in flags if f) / len(flags)


def a12_effect_size(control: list[float], treatment: list[float]) -> float:
    """Exact Vargha-Delaney A12 for the treatment arm.

    A12 = P(treatment > control) + 0.5 * P(treatment == control), over every
    (treatment, control) pair. 0.5 == no effect, 1.0 == treatment always
    larger, 0.0 == treatment always smaller. This equals U_treatment / (n1*n2),
    where U_treatment is scipy's Mann-Whitney U for the treatment group
    (ties counted as half).
    """
    n1, n2 = len(control), len(treatment)
    if n1 == 0 or n2 == 0:
        raise ValueError("both arms must contain at least one sample")
    score = 0.0
    for t in treatment:
        for c in control:
            if t > c:
                score += 1.0
            elif t == c:
                score += 0.5
    return score / (n1 * n2)


def _twosided_mwu(control: list[float], treatment: list[float]) -> tuple[float, float]:
    """Return (U_treatment, two-sided p) via scipy.

    scipy picks exact vs. asymptotic automatically and applies tie/rank
    corrections. An all-tied (zero-variance) sample yields p=NaN, which we
    normalise to 1.0: no evidence of any difference. p is clamped to [0, 1].
    """
    res = _sp_stats.mannwhitneyu(treatment, control, alternative="two-sided")
    u = float(res.statistic)
    p = float(res.pvalue)
    if isnan(p):
        p = 1.0
    return u, min(max(p, 0.0), 1.0)


def _bootstrap_a12_ci(
    control: list[float],
    treatment: list[float],
    *,
    n_boot: int = 2000,
    seed: int = 20261016,
) -> tuple[float, float]:
    """Deterministic 95% percentile-bootstrap CI for A12."""
    import numpy as np

    c = np.asarray(control, dtype=float)
    t = np.asarray(treatment, dtype=float)
    n1, n2 = c.shape[0], t.shape[0]
    rng = np.random.default_rng(seed)
    vals = np.empty(n_boot)
    for i in range(n_boot):
        cb = c[rng.integers(0, n1, n1)]
        tb = t[rng.integers(0, n2, n2)]
        gt = (tb[:, None] > cb[None, :]).mean()
        eq = (tb[:, None] == cb[None, :]).mean()
        vals[i] = gt + 0.5 * eq
    return (float(np.quantile(vals, 0.025)), float(np.quantile(vals, 0.975)))


def _direction_from_a12(a12: float) -> str:
    if a12 > 0.5:
        return "treatment_higher"
    if a12 < 0.5:
        return "treatment_lower"
    return "no_difference"


def _direction_from_medians(med_c: float | None, med_t: float | None) -> str:
    if med_c is None or med_t is None:
        return "unknown"
    if med_t > med_c:
        return "treatment_higher"
    if med_t < med_c:
        return "treatment_lower"
    return "no_difference"


def compare_arms(
    control: list[float],
    treatment: list[float],
    *,
    control_failed: list[bool] | None = None,
    treatment_failed: list[bool] | None = None,
    backfilled: bool = False,
) -> StatsReport:
    """Compare two *independent* arms (control vs treatment).

    ``control_failed`` / ``treatment_failed`` are optional per-run success
    flags (True == the run failed); when supplied the failure rate per arm is
    reported. ``backfilled`` marks a post-hoc reconstructed comparison.

    Independence: pass one number per independent campaign, not per episode.
    """
    n1, n2 = len(control), len(treatment)
    med_c = median(control) if control else None
    med_t = median(treatment) if treatment else None
    fr_c = _failure_rate(control_failed, n1)
    fr_t = _failure_rate(treatment_failed, n2)

    # No data at all -> fully uncomputable, never a fake effect size of 0.
    if n1 == 0 or n2 == 0:
        return StatsReport(
            n_per_arm=min(n1, n2),
            a12=None,
            mann_whitney_u=None,
            p_value_approx=None,
            significant=False,
            median_control=med_c,
            median_treatment=med_t,
            failure_rate_control=fr_c,
            failure_rate_treatment=fr_t,
            direction="unknown",
            backfilled=backfilled,
            computable=False,
            a12_ci=None,
        )

    # Descriptive direction from medians; refined by A12 once computed.
    direction = _direction_from_medians(med_c, med_t)
    a12: float | None = None
    u: float | None = None
    p: float | None = None
    significant = False
    computable = False
    ci: tuple[float, float] | None = None

    if n1 >= MIN_PER_ARM and n2 >= MIN_PER_ARM and _SCIPY_AVAILABLE:
        a12 = a12_effect_size(control, treatment)
        u, p = _twosided_mwu(control, treatment)
        direction = _direction_from_a12(a12)
        significant = bool(p < 0.05)
        computable = True
        try:
            ci = _bootstrap_a12_ci(control, treatment)
        except Exception:
            ci = None

    return StatsReport(
        n_per_arm=min(n1, n2),
        a12=a12,
        mann_whitney_u=u,
        p_value_approx=p,
        significant=significant,
        median_control=med_c,
        median_treatment=med_t,
        failure_rate_control=fr_c,
        failure_rate_treatment=fr_t,
        direction=direction,
        backfilled=backfilled,
        computable=computable,
        a12_ci=ci,
    )


def compare_paired(
    baseline: list[float],
    treatment: list[float],
    *,
    backfilled: bool = False,
) -> StatsReport:
    """Compare a matched/paired design with the Wilcoxon signed-rank test.

    ``baseline[i]`` and ``treatment[i]`` are one matched observation (e.g. the
    same corpus / seed evaluated under both arms). Independent campaigns must
    use :func:`compare_arms`, not this entry. Returns medians, the median
    treatment-minus-baseline difference, and the two-sided Wilcoxon p when
    ``n >= MIN_PER_ARM``; otherwise ``computable=False`` with None effect
    fields.
    """
    n = min(len(baseline), len(treatment))
    med_b = median(baseline) if baseline else None
    med_t = median(treatment) if treatment else None
    diffs = [treatment[i] - baseline[i] for i in range(n)] if n else []
    med_diff = median(diffs) if diffs else None
    if med_diff is None:
        direction = "unknown"
    elif med_diff > 0:
        direction = "treatment_higher"
    elif med_diff < 0:
        direction = "treatment_lower"
    else:
        direction = "no_difference"

    p: float | None = None
    significant = False
    computable = False
    if n >= MIN_PER_ARM and baseline and treatment and _SCIPY_AVAILABLE:
        try:
            res = _sp_stats.wilcoxon(baseline[:n], treatment[:n])
            p = float(res.pvalue)
            if isnan(p):
                p = 1.0
            p = min(max(p, 0.0), 1.0)
            significant = bool(p < 0.05)
            computable = True
        except Exception:
            p = None
            significant = False
            computable = False

    return StatsReport(
        n_per_arm=n,
        a12=None,
        mann_whitney_u=None,
        p_value_approx=p,
        significant=significant,
        median_control=med_b,
        median_treatment=med_t,
        failure_rate_control=None,
        failure_rate_treatment=None,
        direction=direction,
        backfilled=backfilled,
        computable=computable,
        a12_ci=None,
        median_difference=med_diff,
    )
