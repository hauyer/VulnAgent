"""Stats report tests -- W8: scipy cross-checks and honest small-sample semantics."""

from __future__ import annotations

import pytest
from scipy import stats as sps

from vulnagent.fuzz.stats_report import (
    MIN_PER_ARM,
    StatsReport,
    a12_effect_size,
    compare_arms,
    compare_paired,
)


class TestStatsReport:
    def test_n_below_threshold_not_significant(self) -> None:
        r = compare_arms([1, 2, 3], [4, 5, 6])
        assert r.significant is False

    def test_significant_difference(self) -> None:
        control = [100.0] * 10
        treatment = [200.0] * 10
        r = compare_arms(control, treatment)
        assert r.n_per_arm == 10
        assert r.a12 > 0.5

    def test_identical_arms(self) -> None:
        r = compare_arms([100.0] * 10, [100.0] * 10)
        assert r.a12 == 0.5


class TestSmallSampleHonesty:
    def test_below_floor_effect_is_none_not_zero(self) -> None:
        # n < 10: effect size must be None (never 0.0, which would read as the
        # treatment being clearly worse).
        r = compare_arms([1, 2, 3], [4, 5, 6])
        assert r.computable is False
        assert r.a12 is None
        assert r.mann_whitney_u is None
        assert r.p_value_approx is None
        assert r.significant is False
        # medians and a median-driven direction are still reported.
        assert r.median_control == 2
        assert r.median_treatment == 5
        assert r.direction == "treatment_higher"

    def test_empty_arm_is_uncomputable(self) -> None:
        r = compare_arms([], [1.0, 2.0, 3.0])
        assert r.computable is False
        assert r.a12 is None
        assert r.p_value_approx is None
        assert r.direction == "unknown"
        assert r.median_control is None
        assert r.median_treatment == 2.0

    def test_empty_both_arms(self) -> None:
        r = compare_arms([], [])
        assert r.computable is False
        assert r.a12 is None
        assert r.n_per_arm == 0


class TestPRangeAndDirection:
    @pytest.mark.parametrize(
        "control,treatment",
        [
            ([100.0] * 10, [200.0] * 10),
            ([100.0] * 10, [100.0] * 10),
            (list(range(1, 11)), list(range(11, 21))),
            ([1, 2, 3, 4, 5, 6, 7, 8, 9, 10], [5, 5, 5, 5, 5, 5, 5, 5, 5, 5]),
        ],
    )
    def test_p_always_in_unit_interval(self, control: list[float], treatment: list[float]) -> None:
        r = compare_arms(control, treatment)
        assert r.computable is True
        # The old broken formula produced p=2 at z=0; that must never return.
        assert r.p_value_approx is not None
        assert 0.0 <= r.p_value_approx <= 1.0
        assert r.p_value_approx != 2.0

    def test_direction_follows_a12_not_tail_flipping(self) -> None:
        # Treatment worse: A12 < 0.5 -> direction treatment_lower, and we must
        # NOT flip the test to claim a gain.
        r = compare_arms(list(range(11, 21)), list(range(1, 11)))
        assert r.a12 < 0.5
        assert r.direction == "treatment_lower"
        # Symmetric run the other way agrees.
        r2 = compare_arms(list(range(1, 11)), list(range(11, 21)))
        assert r2.a12 > 0.5
        assert r2.direction == "treatment_higher"
        assert r.significant == r2.significant  # two-sided p is symmetric


class TestSciPyCrossCheck:
    @pytest.mark.parametrize(
        "control,treatment",
        [
            # clearly separated
            ([100.0] * 10, [200.0] * 10),
            # all-tied
            ([7.0] * 10, [7.0] * 10),
            # mixed ties inside real data
            ([1.0, 2.0, 2.0, 3.0, 5.0, 5.0, 5.0, 8.0, 9.0, 10.0],
             [3.0, 3.0, 4.0, 4.0, 5.0, 6.0, 7.0, 7.0, 7.0, 11.0]),
            # unequal group sizes (both arms still above the n>=10 floor)
            ([1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0, 11.0, 12.0],
             [5.0, 6.0, 7.0, 8.0, 9.0, 10.0, 11.0, 12.0, 13.0, 14.0]),
        ],
    )
    def test_mwu_matches_scipy_two_sided(self, control: list[float], treatment: list[float]) -> None:
        r = compare_arms(control, treatment)
        # scipy U for treatment (first arg), two-sided p.
        direct = sps.mannwhitneyu(treatment, control, alternative="two-sided")
        expected_u = float(direct.statistic)
        expected_p = float(direct.pvalue)
        import math

        if math.isnan(expected_p):
            expected_p = 1.0
        expected_p = min(max(expected_p, 0.0), 1.0)

        assert r.mann_whitney_u == pytest.approx(expected_u, rel=1e-9)
        assert r.p_value_approx == pytest.approx(expected_p, rel=1e-9, abs=1e-12)
        # A12 == U_treatment / (n1*n2) by definition.
        assert r.a12 == pytest.approx(expected_u / (len(control) * len(treatment)), rel=1e-9)
        assert r.significant == bool(expected_p < 0.05)

    def test_hand_a12_known_value(self) -> None:
        # P(B>A)+0.5 P(B==A) over A=[1,2], B=[2,3]: 0.875.
        assert a12_effect_size(control=[1, 2], treatment=[2, 3]) == 0.875
        assert a12_effect_size(control=[2, 3], treatment=[1, 2]) == 0.125

    def test_ties_u_uses_midranks_not_strict_wins(self) -> None:
        # Old code counted strict wins only. With ties, U must include half ties.
        control = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0]
        treatment = [5.0] * 10  # ten copies of the median value
        r = compare_arms(control, treatment)
        direct = sps.mannwhitneyu(treatment, control, alternative="two-sided")
        # Each treatment=5 beats controls 1..4 (4 wins), ties control=5 (0.5),
        # loses to 6..10: 4.5 per treatment value x 10 copies = 45.0.
        assert r.mann_whitney_u == pytest.approx(float(direct.statistic))
        assert r.a12 == pytest.approx((10 * (4 + 0.5)) / 100.0)


class TestPairedWilcoxon:
    def test_paired_uses_wilcoxon(self) -> None:
        baseline = list(range(1, 11))
        treatment = [x + 10 for x in range(1, 11)]
        r = compare_paired(baseline, treatment)
        direct = sps.wilcoxon(baseline, treatment)
        assert r.computable is True
        assert r.p_value_approx == pytest.approx(float(direct.pvalue), rel=1e-9, abs=1e-12)
        assert r.median_difference == 10.0
        assert r.direction == "treatment_higher"
        assert r.significant is True
        # A12 is an unpaired quantity: paired report leaves it None.
        assert r.a12 is None

    def test_paired_identical(self) -> None:
        same = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0]
        r = compare_paired(same, list(same))
        assert r.computable is True
        assert r.median_difference == 0.0
        assert r.direction == "no_difference"
        assert r.significant is False

    def test_paired_small_n_uncomputable(self) -> None:
        r = compare_paired([1, 2, 3], [2, 3, 4])
        assert r.computable is False
        assert r.p_value_approx is None
        assert r.median_difference == 1.0


class TestFailureRates:
    def test_failure_rates_reported(self) -> None:
        r = compare_arms(
            list(range(1, 11)), list(range(11, 21)),
            control_failed=[True] * 9 + [False],
            treatment_failed=[True] + [False] * 9,
        )
        assert r.failure_rate_control == pytest.approx(0.9)
        assert r.failure_rate_treatment == pytest.approx(0.1)

    def test_backfilled_flag(self) -> None:
        r = compare_arms(list(range(1, 11)), list(range(11, 21)), backfilled=True)
        assert r.backfilled is True
        assert isinstance(r, StatsReport)
