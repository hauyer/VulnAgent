"""Phase 3C: Confidence calibration evaluator and leak-free out-of-fold calibrator.

Pure, dependency-free mathematical metrics for evaluating whether an agent's
stated confidence reflects true empirical accuracy:

  * **ECE** (Expected Calibration Error, uniform bins on ``[0, 1]``)
  * **Brier Score** + **Constant-Prevalence Baseline Brier** + **Brier Skill Score**
  * **Selective Accuracy** (accuracy among non-abstained decisions)
  * **Coverage** (fraction of cases where the system renders a decision)
  * **High-Confidence Error Rate** (symmetric high-certainty errors & high-p FP)
  * **Risk-Coverage Curve** across certainty thresholds

Mandatory scientific scope discipline: every ``CalibrationReport`` carries an
explicit ``scope_type`` tag (``mathematical_unit_check``,
``synthetic_conflict_benchmark``, or ``real_historical_offline``) so synthetic
benchmarks can never be conflated with real historical model calibration.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any, Sequence

__all__ = [
    "CALIBRATION_REPORT_SCHEMA",
    "SCOPE_MATHEMATICAL_UNIT",
    "SCOPE_REAL_HISTORICAL",
    "SCOPE_SYNTHETIC_BENCHMARK",
    "VALID_CALIBRATION_SCOPES",
    "BinStat",
    "CalibrationReport",
    "CalibrationSample",
    "EvidenceTierCalibrator",
    "cross_validated_calibrate",
    "evaluate_calibration",
]

CALIBRATION_REPORT_SCHEMA = "confidence-calibration-report/1"

SCOPE_MATHEMATICAL_UNIT = "mathematical_unit_check"
SCOPE_SYNTHETIC_BENCHMARK = "synthetic_conflict_benchmark"
SCOPE_REAL_HISTORICAL = "real_historical_offline"

VALID_CALIBRATION_SCOPES = frozenset({
    SCOPE_MATHEMATICAL_UNIT,
    SCOPE_SYNTHETIC_BENCHMARK,
    SCOPE_REAL_HISTORICAL,
})


def _validate_probability(value: Any, label: str = "confidence") -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{label} must be a real number in [0, 1], got {value!r}")
    num = float(value)
    if math.isnan(num) or math.isinf(num) or num < 0.0 or num > 1.0:
        raise ValueError(f"{label} must be finite and within [0.0, 1.0], got {value!r}")
    return num


@dataclass(frozen=True, slots=True)
class CalibrationSample:
    """One prediction + ground-truth observation for calibration evaluation."""

    sample_id: str
    confidence: float
    outcome: bool
    abstained: bool = False
    predicted_positive: bool | None = None
    evidence_class: str = ""
    group: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "confidence", _validate_probability(self.confidence))
        if type(self.outcome) is not bool:
            raise ValueError(f"outcome must be bool, got {self.outcome!r}")
        if type(self.abstained) is not bool:
            raise ValueError(f"abstained must be bool, got {self.abstained!r}")
        if self.predicted_positive is not None and type(self.predicted_positive) is not bool:
            raise ValueError("predicted_positive must be bool or None")

    @property
    def effective_predicted_positive(self) -> bool:
        if self.predicted_positive is not None:
            return self.predicted_positive
        return self.confidence >= 0.5

    @property
    def decision_certainty(self) -> float:
        return max(self.confidence, 1.0 - self.confidence)


@dataclass(frozen=True, slots=True)
class BinStat:
    """Calibration statistics for one uniform probability bin."""

    bin_index: int
    lower: float
    upper: float
    count: int
    avg_confidence: float | None
    empirical_rate: float | None
    abs_gap: float | None

    def as_dict(self) -> dict[str, Any]:
        return {
            "bin_index": self.bin_index,
            "lower": round(self.lower, 4),
            "upper": round(self.upper, 4),
            "count": self.count,
            "avg_confidence": None if self.avg_confidence is None else round(self.avg_confidence, 6),
            "empirical_rate": None if self.empirical_rate is None else round(self.empirical_rate, 6),
            "abs_gap": None if self.abs_gap is None else round(self.abs_gap, 6),
        }


@dataclass(frozen=True, slots=True)
class CalibrationReport:
    """Complete Phase 3C calibration and selective-prediction report."""

    scope_type: str
    scope_label: str
    total_count: int
    answered_count: int
    abstained_count: int
    coverage: float
    selective_accuracy: float | None
    overall_accuracy_all: float | None
    ece_answered: float | None
    ece_all: float | None
    brier_answered: float | None
    brier_all: float | None
    brier_constant_baseline: float | None
    brier_skill_score: float | None
    brier_beats_constant_baseline: bool
    prevalence: float | None
    high_conf_threshold: float
    high_conf_count: int
    high_conf_error_count: int
    high_conf_error_rate: float | None
    high_conf_error_over_all: float
    high_conf_positive_count: int
    high_conf_positive_error_count: int
    high_conf_positive_error_rate: float | None
    bins_answered: tuple[BinStat, ...]
    risk_coverage_curve: tuple[dict[str, Any], ...]
    schema: str = CALIBRATION_REPORT_SCHEMA

    def as_dict(self) -> dict[str, Any]:
        def _r(val: float | None) -> float | None:
            return None if val is None else round(val, 6)

        return {
            "schema": self.schema,
            "scope_type": self.scope_type,
            "scope_label": self.scope_label,
            "total_count": self.total_count,
            "answered_count": self.answered_count,
            "abstained_count": self.abstained_count,
            "coverage": round(self.coverage, 6),
            "selective_accuracy": _r(self.selective_accuracy),
            "overall_accuracy_all": _r(self.overall_accuracy_all),
            "ece_answered": _r(self.ece_answered),
            "ece_all": _r(self.ece_all),
            "brier_answered": _r(self.brier_answered),
            "brier_all": _r(self.brier_all),
            "brier_constant_baseline": _r(self.brier_constant_baseline),
            "brier_skill_score": _r(self.brier_skill_score),
            "brier_beats_constant_baseline": self.brier_beats_constant_baseline,
            "prevalence": _r(self.prevalence),
            "high_conf_threshold": self.high_conf_threshold,
            "high_conf_count": self.high_conf_count,
            "high_conf_error_count": self.high_conf_error_count,
            "high_conf_error_rate": _r(self.high_conf_error_rate),
            "high_conf_error_over_all": round(self.high_conf_error_over_all, 6),
            "high_conf_positive_count": self.high_conf_positive_count,
            "high_conf_positive_error_count": self.high_conf_positive_error_count,
            "high_conf_positive_error_rate": _r(self.high_conf_positive_error_rate),
            "bins_answered": [b.as_dict() for b in self.bins_answered],
            "risk_coverage_curve": [dict(pt) for pt in self.risk_coverage_curve],
        }


def _compute_ece_and_bins(
    items: Sequence[CalibrationSample],
    num_bins: int,
) -> tuple[float | None, tuple[BinStat, ...]]:
    n = len(items)
    if n == 0:
        return None, ()
    buckets: list[list[CalibrationSample]] = [[] for _ in range(num_bins)]
    for sample in items:
        idx = min(num_bins - 1, int(sample.confidence * num_bins))
        buckets[idx].append(sample)

    ece = 0.0
    stats: list[BinStat] = []
    for idx, bucket in enumerate(buckets):
        lo = idx / num_bins
        hi = (idx + 1) / num_bins
        if not bucket:
            stats.append(BinStat(idx, lo, hi, 0, None, None, None))
            continue
        avg_conf = sum(s.confidence for s in bucket) / len(bucket)
        emp_rate = sum(1.0 if s.outcome else 0.0 for s in bucket) / len(bucket)
        gap = abs(emp_rate - avg_conf)
        ece += (len(bucket) / n) * gap
        stats.append(BinStat(idx, lo, hi, len(bucket), avg_conf, emp_rate, gap))
    return ece, tuple(stats)


def _compute_brier(items: Sequence[CalibrationSample]) -> float | None:
    if not items:
        return None
    return sum((s.confidence - (1.0 if s.outcome else 0.0)) ** 2 for s in items) / len(items)


def evaluate_calibration(
    samples: Sequence[CalibrationSample],
    *,
    scope_type: str,
    scope_label: str = "",
    num_bins: int = 10,
    high_conf_threshold: float = 0.80,
) -> CalibrationReport:
    """Compute exact ECE, Brier, Selective Accuracy, Coverage & High-Conf Error."""
    if scope_type not in VALID_CALIBRATION_SCOPES:
        raise ValueError(f"invalid scope_type: {scope_type!r}")
    if num_bins < 1:
        raise ValueError("num_bins must be >= 1")
    thresh = _validate_probability(high_conf_threshold, "high_conf_threshold")

    all_items = list(samples)
    total = len(all_items)
    answered = [s for s in all_items if not s.abstained]
    abstained = total - len(answered)
    coverage = 0.0 if total == 0 else len(answered) / total

    selective_acc: float | None = None
    if answered:
        correct_ans = sum(1 for s in answered if s.effective_predicted_positive is s.outcome)
        selective_acc = correct_ans / len(answered)

    overall_acc: float | None = None
    if total:
        correct_all = sum(1 for s in all_items if s.effective_predicted_positive is s.outcome)
        overall_acc = correct_all / total

    ece_ans, bins_ans = _compute_ece_and_bins(answered, num_bins)
    ece_all, _ = _compute_ece_and_bins(all_items, num_bins)
    brier_ans = _compute_brier(answered)
    brier_all = _compute_brier(all_items)

    prevalence: float | None = None
    brier_base: float | None = None
    bss: float | None = None
    beats_base = False
    if total:
        prevalence = sum(1.0 if s.outcome else 0.0 for s in all_items) / total
        brier_base = prevalence * (1.0 - prevalence)
        if brier_all is not None:
            beats_base = brier_all < brier_base
            if brier_base > 0.0:
                bss = 1.0 - (brier_all / brier_base)

    # High-confidence errors: evaluated on non-abstained predictions whose
    # decision certainty max(p, 1-p) >= threshold (both directions!).
    high_conf = [s for s in answered if s.decision_certainty >= thresh]
    high_conf_err = [s for s in high_conf if s.effective_predicted_positive is not s.outcome]
    high_conf_err_rate = None if not high_conf else len(high_conf_err) / len(high_conf)
    high_conf_err_over_all = 0.0 if total == 0 else len(high_conf_err) / total

    # High-confidence POSITIVE errors (p >= threshold while ground truth is False)
    high_pos = [s for s in answered if s.confidence >= thresh]
    high_pos_err = [s for s in high_pos if not s.outcome]
    high_pos_err_rate = None if not high_pos else len(high_pos_err) / len(high_pos)

    curve: list[dict[str, Any]] = []
    for t in (0.50, 0.60, 0.70, 0.80, 0.90):
        subset = [s for s in answered if s.decision_certainty >= t]
        cov_t = 0.0 if total == 0 else len(subset) / total
        acc_t = (
            None if not subset
            else sum(1 for s in subset if s.effective_predicted_positive is s.outcome) / len(subset)
        )
        curve.append({
            "certainty_threshold": t,
            "answered_count": len(subset),
            "coverage": round(cov_t, 6),
            "selective_accuracy": None if acc_t is None else round(acc_t, 6),
            "selective_risk": None if acc_t is None else round(1.0 - acc_t, 6),
        })

    return CalibrationReport(
        scope_type=scope_type,
        scope_label=scope_label,
        total_count=total,
        answered_count=len(answered),
        abstained_count=abstained,
        coverage=coverage,
        selective_accuracy=selective_acc,
        overall_accuracy_all=overall_acc,
        ece_answered=ece_ans,
        ece_all=ece_all,
        brier_answered=brier_ans,
        brier_all=brier_all,
        brier_constant_baseline=brier_base,
        brier_skill_score=bss,
        brier_beats_constant_baseline=beats_base,
        prevalence=prevalence,
        high_conf_threshold=thresh,
        high_conf_count=len(high_conf),
        high_conf_error_count=len(high_conf_err),
        high_conf_error_rate=high_conf_err_rate,
        high_conf_error_over_all=high_conf_err_over_all,
        high_conf_positive_count=len(high_pos),
        high_conf_positive_error_count=len(high_pos_err),
        high_conf_positive_error_rate=high_pos_err_rate,
        bins_answered=bins_ans,
        risk_coverage_curve=tuple(curve),
    )


class EvidenceTierCalibrator:
    """Laplace-smoothed histogram/tier probability calibrator (zero external deps).

    Learns calibrated probabilities strictly from training samples grouped by
    ``(evidence_class, coarse_bin)`` with fallback to ``evidence_class`` then
    global prevalence.
    """

    def __init__(self, *, num_bins: int = 5, prior_strength: float = 2.0) -> None:
        self.num_bins = max(1, int(num_bins))
        self.prior_strength = max(0.0, float(prior_strength))
        self._global_rate: float = 0.5
        self._tier_stats: dict[str, tuple[float, int]] = {}
        self._cell_stats: dict[tuple[str, int], tuple[float, int]] = {}

    def _bin_of(self, conf: float) -> int:
        return min(self.num_bins - 1, int(conf * self.num_bins))

    def fit(self, train_samples: Sequence[CalibrationSample]) -> EvidenceTierCalibrator:
        items = list(train_samples)
        if not items:
            return self
        total_pos = sum(1.0 if s.outcome else 0.0 for s in items)
        self._global_rate = total_pos / len(items)

        tier_acc: dict[str, list[float]] = {}
        cell_acc: dict[tuple[str, int], list[float]] = {}
        for s in items:
            y = 1.0 if s.outcome else 0.0
            tier = s.evidence_class or "_default"
            tier_acc.setdefault(tier, []).append(y)
            cell_acc.setdefault((tier, self._bin_of(s.confidence)), []).append(y)

        self._tier_stats = {
            tier: (
                (sum(ys) + self.prior_strength * self._global_rate)
                / (len(ys) + self.prior_strength),
                len(ys),
            )
            for tier, ys in tier_acc.items()
        }
        self._cell_stats = {}
        for (tier, b), ys in cell_acc.items():
            tier_prior = self._tier_stats[tier][0]
            rate = (sum(ys) + self.prior_strength * tier_prior) / (len(ys) + self.prior_strength)
            self._cell_stats[(tier, b)] = (rate, len(ys))
        return self

    def predict_probability(self, sample: CalibrationSample) -> float:
        tier = sample.evidence_class or "_default"
        key = (tier, self._bin_of(sample.confidence))
        if key in self._cell_stats and self._cell_stats[key][1] >= 2:
            return max(0.001, min(0.999, self._cell_stats[key][0]))
        if tier in self._tier_stats:
            return max(0.001, min(0.999, self._tier_stats[tier][0]))
        return max(0.001, min(0.999, self._global_rate))


def cross_validated_calibrate(
    samples: Sequence[CalibrationSample],
    *,
    folds: int = 5,
    num_bins: int = 5,
    prior_strength: float = 2.0,
) -> list[CalibrationSample]:
    """Deterministic stratified K-fold out-of-fold calibration (zero leakage)."""
    items = list(samples)
    if len(items) < 2:
        return items
    k = max(2, min(int(folds), len(items)))

    pos_indices = [i for i, s in enumerate(items) if s.outcome]
    neg_indices = [i for i, s in enumerate(items) if not s.outcome]
    fold_of: dict[int, int] = {}
    for rank, idx in enumerate(pos_indices):
        fold_of[idx] = rank % k
    for rank, idx in enumerate(neg_indices):
        fold_of[idx] = rank % k

    out: list[CalibrationSample | None] = [None] * len(items)
    for f in range(k):
        train = [items[i] for i in range(len(items)) if fold_of[i] != f]
        test_idxs = [i for i in range(len(items)) if fold_of[i] == f]
        cal = EvidenceTierCalibrator(num_bins=num_bins, prior_strength=prior_strength).fit(train)
        for idx in test_idxs:
            s = items[idx]
            p = cal.predict_probability(s)
            out[idx] = CalibrationSample(
                sample_id=s.sample_id,
                confidence=p,
                outcome=s.outcome,
                abstained=s.abstained,
                predicted_positive=(p >= 0.5),
                evidence_class=s.evidence_class,
                group=s.group,
            )
    return [item for item in out if item is not None]
