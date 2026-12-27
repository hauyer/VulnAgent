"""Phase 3C / 3.5: Confidence calibration, classification discrimination & leak-free split evaluators.

Pure, dependency-free mathematical framework that **strictly separates**:
  1. **Probability Calibration** (``ECE``, ``Brier``, ``Brier Skill Score``,
     train-fold constant-prevalence baseline)
  2. **Classification & Discrimination** (``ConfusionMatrix``, ``Precision``,
     ``Recall``, ``F1``, ``Balanced Accuracy``, ``MCC``, ``PR-AUC``, ``ROC-AUC``,
     ``Positive Coverage``, ``All-Negative Majority Baseline``)
  3. **Three Explicit Split Protocols**:
     * ``stratified_kfold`` — within-distribution historical baseline (explicitly
       audits and discloses any cross-group overlap)
     * ``group_kfold`` — Union-Find multi-axis group isolation guaranteeing
       **0 project overlap AND 0 patch-SHA256 overlap** across every train/test fold
     * ``temporal_holdout`` — strictly chronological earlier-train / later-test split
       with train-only constant prevalence baseline

Mandatory scientific scope discipline: every ``CalibrationReport`` carries an
explicit ``scope_type`` tag (``mathematical_unit_check``,
``synthetic_conflict_benchmark``, or ``real_historical_offline``) and explicit
sample-size & bootstrap 95% confidence interval disclosure.
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

__all__ = [
    "CALIBRATION_REPORT_SCHEMA",
    "PROTOCOL_GROUP_KFOLD",
    "PROTOCOL_STRATIFIED_KFOLD",
    "PROTOCOL_TEMPORAL_HOLDOUT",
    "SCOPE_MATHEMATICAL_UNIT",
    "SCOPE_REAL_HISTORICAL",
    "SCOPE_SYNTHETIC_BENCHMARK",
    "VALID_CALIBRATION_SCOPES",
    "BinStat",
    "CalibrationReport",
    "CalibrationSample",
    "ClassificationMetrics",
    "ConfusionMatrix",
    "EvidenceTierCalibrator",
    "SplitEvaluationResult",
    "compute_classification_metrics",
    "cross_validated_calibrate",
    "evaluate_calibration",
    "evaluate_stratified_kfold",
    "group_cross_validated_calibrate",
    "temporal_holdout_calibrate",
]

CALIBRATION_REPORT_SCHEMA = "confidence-calibration-report/2"

SCOPE_MATHEMATICAL_UNIT = "mathematical_unit_check"
SCOPE_SYNTHETIC_BENCHMARK = "synthetic_conflict_benchmark"
SCOPE_REAL_HISTORICAL = "real_historical_offline"

VALID_CALIBRATION_SCOPES = frozenset({
    SCOPE_MATHEMATICAL_UNIT,
    SCOPE_SYNTHETIC_BENCHMARK,
    SCOPE_REAL_HISTORICAL,
})

PROTOCOL_STRATIFIED_KFOLD = "stratified_kfold"
PROTOCOL_GROUP_KFOLD = "group_kfold"
PROTOCOL_TEMPORAL_HOLDOUT = "temporal_holdout"


def _validate_probability(value: Any, label: str = "confidence") -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{label} must be a real number in [0, 1], got {value!r}")
    num = float(value)
    if math.isnan(num) or math.isinf(num) or num < 0.0 or num > 1.0:
        raise ValueError(f"{label} must be finite and within [0.0, 1.0], got {value!r}")
    return num


def _r(val: float | None) -> float | None:
    return None if val is None else round(val, 6)


@dataclass(frozen=True, slots=True)
class CalibrationSample:
    """One prediction + ground-truth observation for calibration & classification."""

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
            "avg_confidence": _r(self.avg_confidence),
            "empirical_rate": _r(self.empirical_rate),
            "abs_gap": _r(self.abs_gap),
        }


@dataclass(frozen=True, slots=True)
class ConfusionMatrix:
    """Exact binary confusion matrix with positive/negative marginals."""

    tp: int
    fp: int
    tn: int
    fn: int

    @property
    def total(self) -> int:
        return self.tp + self.fp + self.tn + self.fn

    @property
    def positive_count(self) -> int:
        return self.tp + self.fn

    @property
    def negative_count(self) -> int:
        return self.tn + self.fp

    @property
    def predicted_positive_count(self) -> int:
        return self.tp + self.fp

    @property
    def predicted_negative_count(self) -> int:
        return self.tn + self.fn

    def as_dict(self) -> dict[str, int]:
        return {
            "tp": self.tp,
            "fp": self.fp,
            "tn": self.tn,
            "fn": self.fn,
            "total": self.total,
            "positive_count": self.positive_count,
            "negative_count": self.negative_count,
            "predicted_positive_count": self.predicted_positive_count,
            "predicted_negative_count": self.predicted_negative_count,
        }


@dataclass(frozen=True, slots=True)
class ClassificationMetrics:
    """Phase 3.5 discrimination metrics strictly separated from calibration."""

    threshold: float
    confusion_matrix: ConfusionMatrix
    accuracy: float | None
    precision: float | None
    recall: float | None
    specificity: float | None
    f1: float | None
    balanced_accuracy: float | None
    mcc: float | None
    pr_auc: float | None
    roc_auc: float | None
    max_predicted_confidence: float | None
    positive_prediction_rate: float
    positive_coverage: float | None
    all_negative_baseline_accuracy: float | None
    all_negative_baseline_balanced_accuracy: float
    all_negative_baseline_recall: float
    pr_auc_constant_baseline: float | None
    beats_all_negative_balanced_accuracy: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "threshold": round(self.threshold, 6),
            "confusion_matrix": self.confusion_matrix.as_dict(),
            "accuracy": _r(self.accuracy),
            "precision": _r(self.precision),
            "recall": _r(self.recall),
            "specificity": _r(self.specificity),
            "f1": _r(self.f1),
            "balanced_accuracy": _r(self.balanced_accuracy),
            "mcc": _r(self.mcc),
            "pr_auc": _r(self.pr_auc),
            "roc_auc": _r(self.roc_auc),
            "max_predicted_confidence": _r(self.max_predicted_confidence),
            "positive_prediction_rate": round(self.positive_prediction_rate, 6),
            "positive_coverage": _r(self.positive_coverage),
            "all_negative_baseline": {
                "accuracy": _r(self.all_negative_baseline_accuracy),
                "balanced_accuracy": round(self.all_negative_baseline_balanced_accuracy, 6),
                "recall": round(self.all_negative_baseline_recall, 6),
                "pr_auc_constant_baseline": _r(self.pr_auc_constant_baseline),
            },
            "beats_all_negative_balanced_accuracy": self.beats_all_negative_balanced_accuracy,
        }


def _compute_pr_auc(items: Sequence[CalibrationSample]) -> float | None:
    """Exact tie-safe Average Precision (step-wise PR-AUC)."""
    total_pos = sum(1 for s in items if s.outcome)
    if total_pos == 0 or not items:
        return None
    by_score: dict[float, list[bool]] = {}
    for s in items:
        by_score.setdefault(s.confidence, []).append(s.outcome)

    ap = 0.0
    cum_tp = 0
    cum_n = 0
    for score in sorted(by_score.keys(), reverse=True):
        outcomes = by_score[score]
        tier_tp = sum(1 for y in outcomes if y)
        cum_tp += tier_tp
        cum_n += len(outcomes)
        if tier_tp > 0:
            ap += (tier_tp / total_pos) * (cum_tp / cum_n)
    return ap


def _compute_roc_auc(items: Sequence[CalibrationSample]) -> float | None:
    """Exact Mann-Whitney U ROC-AUC with midrank tie handling."""
    total_pos = sum(1 for s in items if s.outcome)
    total_neg = len(items) - total_pos
    if total_pos == 0 or total_neg == 0:
        return None
    pairs = sorted(((s.confidence, s.outcome) for s in items), key=lambda x: x[0])
    rank_sum_pos = 0.0
    i = 0
    n = len(pairs)
    while i < n:
        j = i + 1
        while j < n and pairs[j][0] == pairs[i][0]:
            j += 1
        avg_rank = (i + 1 + j) / 2.0
        pos_in_tie = sum(1 for k in range(i, j) if pairs[k][1])
        rank_sum_pos += pos_in_tie * avg_rank
        i = j
    u = rank_sum_pos - (total_pos * (total_pos + 1)) / 2.0
    return u / (total_pos * total_neg)


def compute_classification_metrics(
    items: Sequence[CalibrationSample],
    *,
    threshold: float = 0.5,
    total_positives_in_eval: int | None = None,
    use_explicit_predictions: bool = True,
) -> ClassificationMetrics:
    """Compute full confusion matrix & discrimination metrics (A1–A5)."""
    thresh = _validate_probability(threshold, "threshold")
    seq = list(items)
    n = len(seq)
    tp = fp = tn = fn = 0
    for s in seq:
        pred_pos = (
            s.effective_predicted_positive
            if use_explicit_predictions
            else (s.confidence >= thresh)
        )
        if pred_pos and s.outcome:
            tp += 1
        elif pred_pos and not s.outcome:
            fp += 1
        elif not pred_pos and not s.outcome:
            tn += 1
        else:
            fn += 1

    cm = ConfusionMatrix(tp=tp, fp=fp, tn=tn, fn=fn)
    acc = None if n == 0 else (tp + tn) / n
    prec = None if cm.predicted_positive_count == 0 else tp / cm.predicted_positive_count
    rec = None if cm.positive_count == 0 else tp / cm.positive_count
    spec = None if cm.negative_count == 0 else tn / cm.negative_count
    if cm.positive_count == 0:
        f1 = None
    elif prec is None or rec is None or (prec + rec) == 0.0:
        f1 = 0.0
    else:
        f1 = (2.0 * prec * rec) / (prec + rec)

    bal_acc = (
        None
        if (rec is None or spec is None)
        else 0.5 * (rec + spec)
    )
    denom = (tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)
    if n == 0 or cm.positive_count == 0 or cm.negative_count == 0:
        mcc: float | None = None
    elif denom == 0:
        mcc = 0.0
    else:
        mcc = ((tp * tn) - (fp * fn)) / math.sqrt(denom)

    pr_auc = _compute_pr_auc(seq)
    roc_auc = _compute_roc_auc(seq)
    max_conf = max((s.confidence for s in seq), default=None)
    pos_pred_rate = 0.0 if n == 0 else cm.predicted_positive_count / n
    pos_denom = cm.positive_count if total_positives_in_eval is None else total_positives_in_eval
    pos_cov = None if pos_denom <= 0 else tp / pos_denom
    all_neg_acc = None if n == 0 else cm.negative_count / n
    pr_const = None if n == 0 else cm.positive_count / n
    beats_all_neg = bool(bal_acc is not None and bal_acc > 0.5 + 1e-12)

    return ClassificationMetrics(
        threshold=thresh,
        confusion_matrix=cm,
        accuracy=acc,
        precision=prec,
        recall=rec,
        specificity=spec,
        f1=f1,
        balanced_accuracy=bal_acc,
        mcc=mcc,
        pr_auc=pr_auc,
        roc_auc=roc_auc,
        max_predicted_confidence=max_conf,
        positive_prediction_rate=pos_pred_rate,
        positive_coverage=pos_cov,
        all_negative_baseline_accuracy=all_neg_acc,
        all_negative_baseline_balanced_accuracy=0.5,
        all_negative_baseline_recall=0.0,
        pr_auc_constant_baseline=pr_const,
        beats_all_negative_balanced_accuracy=beats_all_neg,
    )


@dataclass(frozen=True, slots=True)
class CalibrationReport:
    """Complete Phase 3C/3.5 report separating calibration from discrimination."""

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
    # Phase 3.5 separated classification / discrimination & CI / baseline fields
    classification_answered: ClassificationMetrics | None = None
    classification_all: ClassificationMetrics | None = None
    brier_train_constant_baseline: float | None = None
    brier_beats_train_constant_baseline: bool | None = None
    bootstrap_ci_95: dict[str, dict[str, float | None]] = field(default_factory=dict)
    split_protocol: str = "direct_eval"
    group_isolation_audit: dict[str, Any] = field(default_factory=dict)
    schema: str = CALIBRATION_REPORT_SCHEMA

    def as_dict(self) -> dict[str, Any]:
        pos_n = (
            self.classification_all.confusion_matrix.positive_count
            if self.classification_all is not None
            else 0
        )
        neg_n = (
            self.classification_all.confusion_matrix.negative_count
            if self.classification_all is not None
            else 0
        )
        return {
            "schema": self.schema,
            "scope_type": self.scope_type,
            "scope_label": self.scope_label,
            "split_protocol": self.split_protocol,
            "sample_size_disclosure": {
                "total": self.total_count,
                "positive": pos_n,
                "negative": neg_n,
                "answered": self.answered_count,
                "abstained": self.abstained_count,
                "prevalence": _r(self.prevalence),
            },
            # Legacy top-level keys retained for 100% backward compatibility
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
            "brier_train_constant_baseline": _r(self.brier_train_constant_baseline),
            "brier_skill_score": _r(self.brier_skill_score),
            "brier_beats_constant_baseline": self.brier_beats_constant_baseline,
            "brier_beats_train_constant_baseline": self.brier_beats_train_constant_baseline,
            "prevalence": _r(self.prevalence),
            "high_conf_threshold": self.high_conf_threshold,
            "high_conf_count": self.high_conf_count,
            "high_conf_error_count": self.high_conf_error_count,
            "high_conf_error_rate": _r(self.high_conf_error_rate),
            "high_conf_error_over_all": round(self.high_conf_error_over_all, 6),
            "high_conf_positive_count": self.high_conf_positive_count,
            "high_conf_positive_error_count": self.high_conf_positive_error_count,
            "high_conf_positive_error_rate": _r(self.high_conf_positive_error_rate),
            # Strictly separated sections (A5)
            "probability_calibration": {
                "ece_answered": _r(self.ece_answered),
                "ece_all": _r(self.ece_all),
                "brier_answered": _r(self.brier_answered),
                "brier_all": _r(self.brier_all),
                "brier_eval_constant_baseline_reference": _r(self.brier_constant_baseline),
                "brier_train_constant_baseline": _r(self.brier_train_constant_baseline),
                "brier_skill_score": _r(self.brier_skill_score),
                "brier_beats_constant_baseline": self.brier_beats_constant_baseline,
                "brier_beats_train_constant_baseline": self.brier_beats_train_constant_baseline,
            },
            "classification_discrimination": {
                "answered": (
                    None if self.classification_answered is None
                    else self.classification_answered.as_dict()
                ),
                "all": (
                    None if self.classification_all is None
                    else self.classification_all.as_dict()
                ),
            },
            "bootstrap_ci_95": dict(self.bootstrap_ci_95),
            "group_isolation_audit": dict(self.group_isolation_audit),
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


def _bootstrap_ci(
    items: Sequence[CalibrationSample],
    *,
    num_bins: int,
    n_resamples: int,
    seed: int = 20261227,
) -> dict[str, dict[str, float | None]]:
    n = len(items)
    if n < 2 or n_resamples < 20:
        return {}
    rng = random.Random(seed)
    metrics_acc: dict[str, list[float]] = {
        "ece_all": [],
        "brier_all": [],
        "balanced_accuracy_all": [],
        "pr_auc_all": [],
        "recall_all": [],
        "selective_accuracy": [],
    }
    for _ in range(n_resamples):
        draw = [items[rng.randrange(n)] for _ in range(n)]
        ece, _ = _compute_ece_and_bins(draw, num_bins)
        brier = _compute_brier(draw)
        cm_all = compute_classification_metrics(draw)
        ans = [s for s in draw if not s.abstained]
        sel_acc = (
            None if not ans
            else sum(1 for s in ans if s.effective_predicted_positive is s.outcome) / len(ans)
        )
        if ece is not None:
            metrics_acc["ece_all"].append(ece)
        if brier is not None:
            metrics_acc["brier_all"].append(brier)
        if cm_all.balanced_accuracy is not None:
            metrics_acc["balanced_accuracy_all"].append(cm_all.balanced_accuracy)
        if cm_all.pr_auc is not None:
            metrics_acc["pr_auc_all"].append(cm_all.pr_auc)
        if cm_all.recall is not None:
            metrics_acc["recall_all"].append(cm_all.recall)
        if sel_acc is not None:
            metrics_acc["selective_accuracy"].append(sel_acc)

    out: dict[str, dict[str, float | None]] = {}
    for key, vals in metrics_acc.items():
        if not vals:
            out[key] = {"low": None, "high": None, "resamples": 0}
            continue
        vals.sort()
        lo_idx = max(0, int(0.025 * (len(vals) - 1)))
        hi_idx = min(len(vals) - 1, int(0.975 * (len(vals) - 1)))
        out[key] = {
            "low": round(vals[lo_idx], 6),
            "high": round(vals[hi_idx], 6),
            "resamples": len(vals),
        }
    return out


def evaluate_calibration(
    samples: Sequence[CalibrationSample],
    *,
    scope_type: str,
    scope_label: str = "",
    num_bins: int = 10,
    high_conf_threshold: float = 0.80,
    decision_threshold: float = 0.50,
    bootstrap_samples: int = 0,
    brier_train_constant_baseline: float | None = None,
    split_protocol: str = "direct_eval",
    group_isolation_audit: Mapping[str, Any] | None = None,
) -> CalibrationReport:
    """Compute separated calibration AND classification/discrimination metrics."""
    if scope_type not in VALID_CALIBRATION_SCOPES:
        raise ValueError(f"invalid scope_type: {scope_type!r}")
    if num_bins < 1:
        raise ValueError("num_bins must be >= 1")
    thresh = _validate_probability(high_conf_threshold, "high_conf_threshold")
    dec_thresh = _validate_probability(decision_threshold, "decision_threshold")

    all_items = list(samples)
    total = len(all_items)
    answered = [s for s in all_items if not s.abstained]
    abstained = total - len(answered)
    coverage = 0.0 if total == 0 else len(answered) / total
    total_pos = sum(1 for s in all_items if s.outcome)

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
        prevalence = total_pos / total
        brier_base = prevalence * (1.0 - prevalence)
        if brier_all is not None:
            beats_base = brier_all < brier_base
            if brier_base > 0.0:
                bss = 1.0 - (brier_all / brier_base)

    beats_train_base: bool | None = None
    if brier_train_constant_baseline is not None and brier_all is not None:
        beats_train_base = brier_all < brier_train_constant_baseline

    # High-confidence errors (symmetric certainty max(p, 1-p) >= threshold)
    high_conf = [s for s in answered if s.decision_certainty >= thresh]
    high_conf_err = [s for s in high_conf if s.effective_predicted_positive is not s.outcome]
    high_conf_err_rate = None if not high_conf else len(high_conf_err) / len(high_conf)
    high_conf_err_over_all = 0.0 if total == 0 else len(high_conf_err) / total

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
            "selective_accuracy": _r(acc_t),
            "selective_risk": None if acc_t is None else round(1.0 - acc_t, 6),
        })

    cls_answered = compute_classification_metrics(
        answered,
        threshold=dec_thresh,
        total_positives_in_eval=total_pos,
    )
    cls_all = compute_classification_metrics(
        all_items,
        threshold=dec_thresh,
        total_positives_in_eval=total_pos,
    )
    ci_95 = (
        _bootstrap_ci(all_items, num_bins=num_bins, n_resamples=bootstrap_samples)
        if bootstrap_samples >= 20
        else {}
    )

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
        classification_answered=cls_answered,
        classification_all=cls_all,
        brier_train_constant_baseline=brier_train_constant_baseline,
        brier_beats_train_constant_baseline=beats_train_base,
        bootstrap_ci_95=ci_95,
        split_protocol=split_protocol,
        group_isolation_audit=dict(group_isolation_audit or {}),
    )


class EvidenceTierCalibrator:
    """Laplace-smoothed histogram/tier probability calibrator (zero external deps)."""

    def __init__(self, *, num_bins: int = 5, prior_strength: float = 2.0) -> None:
        self.num_bins = max(1, int(num_bins))
        self.prior_strength = max(0.0, float(prior_strength))
        self._global_rate: float = 0.5
        self._tier_stats: dict[str, tuple[float, int]] = {}
        self._cell_stats: dict[tuple[str, int], tuple[float, int]] = {}

    @property
    def train_prevalence(self) -> float:
        return self._global_rate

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


@dataclass(frozen=True, slots=True)
class SplitEvaluationResult:
    """Result of one leak-audited evaluation protocol (stratified / group / temporal)."""

    protocol: str
    samples: tuple[CalibrationSample, ...]
    report_at_fixed_05: CalibrationReport
    report_at_train_prevalence: CalibrationReport
    train_constant_baseline_brier: float | None
    beats_train_constant_baseline: bool
    group_overlap_counts: dict[str, int]
    fold_summaries: tuple[dict[str, Any], ...]

    def as_dict(self) -> dict[str, Any]:
        return {
            "protocol": self.protocol,
            "evaluated_count": len(self.samples),
            "train_constant_baseline_brier": _r(self.train_constant_baseline_brier),
            "beats_train_constant_baseline": self.beats_train_constant_baseline,
            "group_overlap_counts": dict(self.group_overlap_counts),
            "fold_summaries": [dict(f) for f in self.fold_summaries],
            "at_threshold_0_5": self.report_at_fixed_05.as_dict(),
            "at_train_prevalence_threshold": self.report_at_train_prevalence.as_dict(),
        }


def _audit_fold_overlaps(
    items: Sequence[CalibrationSample],
    fold_assignments: Sequence[int],
    metadata_by_id: Mapping[str, Mapping[str, str]],
    isolation_axes: Sequence[str],
) -> dict[str, int]:
    """Count distinct values per axis that appear in >1 fold (0 = strict isolation)."""
    overlaps: dict[str, int] = {}
    for axis in isolation_axes:
        folds_per_val: dict[str, set[int]] = {}
        for sample, fold_id in zip(items, fold_assignments):
            val = str((metadata_by_id.get(sample.sample_id) or {}).get(axis) or "").strip()
            if val:
                folds_per_val.setdefault(val, set()).add(fold_id)
        overlaps[axis] = sum(1 for fs in folds_per_val.values() if len(fs) > 1)
    return overlaps


def _evaluate_fold_assignments(
    items: Sequence[CalibrationSample],
    fold_assignments: Sequence[int],
    *,
    protocol: str,
    scope_type: str,
    scope_label: str,
    num_bins: int,
    prior_strength: float,
    bootstrap_samples: int,
    metadata_by_id: Mapping[str, Mapping[str, str]],
    isolation_axes: Sequence[str],
) -> SplitEvaluationResult:
    unique_folds = sorted(set(fold_assignments))
    out_fixed: list[CalibrationSample | None] = [None] * len(items)
    out_prev: list[CalibrationSample | None] = [None] * len(items)
    train_const_sq_errors: list[float] = []
    fold_summaries: list[dict[str, Any]] = []

    for f in unique_folds:
        train = [items[i] for i, fid in enumerate(fold_assignments) if fid != f]
        test_idxs = [i for i, fid in enumerate(fold_assignments) if fid == f]
        if not train or not test_idxs:
            continue
        cal = EvidenceTierCalibrator(num_bins=num_bins, prior_strength=prior_strength).fit(train)
        p_train = cal.train_prevalence
        fold_summaries.append({
            "fold": f,
            "train_count": len(train),
            "train_positives": sum(1 for s in train if s.outcome),
            "train_prevalence": round(p_train, 6),
            "test_count": len(test_idxs),
            "test_positives": sum(1 for idx in test_idxs if items[idx].outcome),
        })
        for idx in test_idxs:
            s = items[idx]
            p = cal.predict_probability(s)
            y = 1.0 if s.outcome else 0.0
            train_const_sq_errors.append((p_train - y) ** 2)
            out_fixed[idx] = CalibrationSample(
                sample_id=s.sample_id,
                confidence=p,
                outcome=s.outcome,
                abstained=s.abstained,
                predicted_positive=(p >= 0.5),
                evidence_class=s.evidence_class,
                group=s.group,
            )
            out_prev[idx] = CalibrationSample(
                sample_id=s.sample_id,
                confidence=p,
                outcome=s.outcome,
                abstained=s.abstained,
                predicted_positive=(p > p_train),
                evidence_class=s.evidence_class,
                group=s.group,
            )

    eval_fixed = [x for x in out_fixed if x is not None]
    eval_prev = [x for x in out_prev if x is not None]
    train_base_brier = (
        None if not train_const_sq_errors
        else sum(train_const_sq_errors) / len(train_const_sq_errors)
    )
    overlaps = _audit_fold_overlaps(items, fold_assignments, metadata_by_id, isolation_axes)
    audit_payload = {
        "isolation_axes": list(isolation_axes),
        "overlap_counts": overlaps,
        "zero_group_overlap": all(v == 0 for v in overlaps.values()),
    }
    rep_fixed = evaluate_calibration(
        eval_fixed,
        scope_type=scope_type,
        scope_label=f"{scope_label}_{protocol}_thr05",
        brier_train_constant_baseline=train_base_brier,
        bootstrap_samples=bootstrap_samples,
        split_protocol=protocol,
        group_isolation_audit=audit_payload,
    )
    rep_prev = evaluate_calibration(
        eval_prev,
        scope_type=scope_type,
        scope_label=f"{scope_label}_{protocol}_thr_train_prev",
        brier_train_constant_baseline=train_base_brier,
        bootstrap_samples=bootstrap_samples,
        split_protocol=protocol,
        group_isolation_audit=audit_payload,
    )
    beats_train = bool(
        train_base_brier is not None
        and rep_fixed.brier_all is not None
        and rep_fixed.brier_all < train_base_brier
    )
    return SplitEvaluationResult(
        protocol=protocol,
        samples=tuple(eval_fixed),
        report_at_fixed_05=rep_fixed,
        report_at_train_prevalence=rep_prev,
        train_constant_baseline_brier=train_base_brier,
        beats_train_constant_baseline=beats_train,
        group_overlap_counts=overlaps,
        fold_summaries=tuple(fold_summaries),
    )


def cross_validated_calibrate(
    samples: Sequence[CalibrationSample],
    *,
    folds: int = 5,
    num_bins: int = 5,
    prior_strength: float = 2.0,
) -> list[CalibrationSample]:
    """Deterministic stratified K-fold out-of-fold calibration (within-distribution)."""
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


def evaluate_stratified_kfold(
    samples: Sequence[CalibrationSample],
    *,
    scope_type: str,
    scope_label: str = "",
    folds: int = 5,
    num_bins: int = 5,
    prior_strength: float = 2.0,
    bootstrap_samples: int = 0,
    metadata_by_id: Mapping[str, Mapping[str, str]] | None = None,
    isolation_axes: Sequence[str] = (),
) -> SplitEvaluationResult:
    """Stratified K-fold with train-only baseline & explicit group-overlap disclosure."""
    items = list(samples)
    k = max(2, min(int(folds), len(items)))
    fold_assignments = [0] * len(items)
    for rank, idx in enumerate(i for i, s in enumerate(items) if s.outcome):
        fold_assignments[idx] = rank % k
    for rank, idx in enumerate(i for i, s in enumerate(items) if not s.outcome):
        fold_assignments[idx] = rank % k
    return _evaluate_fold_assignments(
        items,
        fold_assignments,
        protocol=PROTOCOL_STRATIFIED_KFOLD,
        scope_type=scope_type,
        scope_label=scope_label,
        num_bins=num_bins,
        prior_strength=prior_strength,
        bootstrap_samples=bootstrap_samples,
        metadata_by_id=metadata_by_id or {},
        isolation_axes=isolation_axes,
    )


def group_cross_validated_calibrate(
    samples: Sequence[CalibrationSample],
    *,
    scope_type: str,
    scope_label: str = "",
    metadata_by_id: Mapping[str, Mapping[str, str]],
    isolation_axes: Sequence[str],
    folds: int = 5,
    num_bins: int = 5,
    prior_strength: float = 2.0,
    bootstrap_samples: int = 0,
) -> SplitEvaluationResult:
    """Multi-axis Union-Find Group K-Fold guaranteeing ZERO overlap on every axis."""
    items = list(samples)
    n = len(items)
    if n < 2:
        raise ValueError("group_cross_validated_calibrate requires >= 2 samples")
    if not isolation_axes:
        raise ValueError("isolation_axes must be non-empty")

    # Union-Find connects any two samples sharing a non-empty value on ANY axis
    parent = list(range(n))

    def _find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def _union(a: int, b: int) -> None:
        ra, rb = _find(a), _find(b)
        if ra != rb:
            parent[rb] = ra

    for axis in isolation_axes:
        first_seen: dict[str, int] = {}
        for idx, s in enumerate(items):
            val = str((metadata_by_id.get(s.sample_id) or {}).get(axis) or "").strip()
            if not val:
                continue
            if val in first_seen:
                _union(first_seen[val], idx)
            else:
                first_seen[val] = idx

    components_map: dict[int, list[int]] = {}
    for idx in range(n):
        components_map.setdefault(_find(idx), []).append(idx)
    components = list(components_map.values())
    # Largest positive-bearing components assigned first for balanced folds
    components.sort(
        key=lambda idxs: (
            -sum(1 for i in idxs if items[i].outcome),
            -len(idxs),
            items[idxs[0]].sample_id,
        )
    )

    k = max(2, min(int(folds), len(components)))
    fold_pos = [0] * k
    fold_tot = [0] * k
    fold_assignments = [0] * n
    for comp in components:
        c_pos = sum(1 for i in comp if items[i].outcome)
        target_fold = min(range(k), key=lambda f: (fold_pos[f], fold_tot[f], f))
        for i in comp:
            fold_assignments[i] = target_fold
        fold_pos[target_fold] += c_pos
        fold_tot[target_fold] += len(comp)

    return _evaluate_fold_assignments(
        items,
        fold_assignments,
        protocol=PROTOCOL_GROUP_KFOLD,
        scope_type=scope_type,
        scope_label=scope_label,
        num_bins=num_bins,
        prior_strength=prior_strength,
        bootstrap_samples=bootstrap_samples,
        metadata_by_id=metadata_by_id,
        isolation_axes=isolation_axes,
    )


def temporal_holdout_calibrate(
    samples: Sequence[CalibrationSample],
    *,
    scope_type: str,
    scope_label: str = "",
    order_key_by_id: Mapping[str, Any],
    train_fraction: float = 0.70,
    num_bins: int = 5,
    prior_strength: float = 2.0,
    bootstrap_samples: int = 0,
    metadata_by_id: Mapping[str, Mapping[str, str]] | None = None,
    isolation_axes: Sequence[str] = (),
) -> SplitEvaluationResult:
    """Strictly chronological split: earlier samples train, later samples test."""
    items = sorted(
        samples,
        key=lambda s: (str(order_key_by_id.get(s.sample_id, "")), s.sample_id),
    )
    n = len(items)
    if n < 2:
        raise ValueError("temporal_holdout_calibrate requires >= 2 samples")
    split_idx = max(1, min(n - 1, int(round(n * train_fraction))))
    train = items[:split_idx]
    test = items[split_idx:]

    cal = EvidenceTierCalibrator(num_bins=num_bins, prior_strength=prior_strength).fit(train)
    p_train = cal.train_prevalence

    eval_fixed: list[CalibrationSample] = []
    eval_prev: list[CalibrationSample] = []
    train_const_sq: list[float] = []
    for s in test:
        p = cal.predict_probability(s)
        y = 1.0 if s.outcome else 0.0
        train_const_sq.append((p_train - y) ** 2)
        eval_fixed.append(
            CalibrationSample(
                sample_id=s.sample_id,
                confidence=p,
                outcome=s.outcome,
                abstained=s.abstained,
                predicted_positive=(p >= 0.5),
                evidence_class=s.evidence_class,
                group=s.group,
            )
        )
        eval_prev.append(
            CalibrationSample(
                sample_id=s.sample_id,
                confidence=p,
                outcome=s.outcome,
                abstained=s.abstained,
                predicted_positive=(p > p_train),
                evidence_class=s.evidence_class,
                group=s.group,
            )
        )

    train_base_brier = sum(train_const_sq) / len(train_const_sq)
    meta = metadata_by_id or {}
    overlaps: dict[str, int] = {}
    for axis in isolation_axes:
        tr_vals = {str((meta.get(s.sample_id) or {}).get(axis) or "").strip() for s in train} - {""}
        te_vals = {str((meta.get(s.sample_id) or {}).get(axis) or "").strip() for s in test} - {""}
        overlaps[axis] = len(tr_vals & te_vals)
    audit_payload = {
        "isolation_axes": list(isolation_axes),
        "overlap_counts": overlaps,
        "zero_group_overlap": all(v == 0 for v in overlaps.values()),
        "train_count": len(train),
        "test_count": len(test),
        "train_cutoff_order_key": str(order_key_by_id.get(train[-1].sample_id, "")),
        "test_start_order_key": str(order_key_by_id.get(test[0].sample_id, "")),
    }

    rep_fixed = evaluate_calibration(
        eval_fixed,
        scope_type=scope_type,
        scope_label=f"{scope_label}_{PROTOCOL_TEMPORAL_HOLDOUT}_thr05",
        brier_train_constant_baseline=train_base_brier,
        bootstrap_samples=bootstrap_samples,
        split_protocol=PROTOCOL_TEMPORAL_HOLDOUT,
        group_isolation_audit=audit_payload,
    )
    rep_prev = evaluate_calibration(
        eval_prev,
        scope_type=scope_type,
        scope_label=f"{scope_label}_{PROTOCOL_TEMPORAL_HOLDOUT}_thr_train_prev",
        brier_train_constant_baseline=train_base_brier,
        bootstrap_samples=bootstrap_samples,
        split_protocol=PROTOCOL_TEMPORAL_HOLDOUT,
        group_isolation_audit=audit_payload,
    )
    beats_train = bool(rep_fixed.brier_all is not None and rep_fixed.brier_all < train_base_brier)
    return SplitEvaluationResult(
        protocol=PROTOCOL_TEMPORAL_HOLDOUT,
        samples=tuple(eval_fixed),
        report_at_fixed_05=rep_fixed,
        report_at_train_prevalence=rep_prev,
        train_constant_baseline_brier=train_base_brier,
        beats_train_constant_baseline=beats_train,
        group_overlap_counts=overlaps,
        fold_summaries=(
            {
                "fold": 0,
                "train_count": len(train),
                "train_positives": sum(1 for s in train if s.outcome),
                "train_prevalence": round(p_train, 6),
                "test_count": len(test),
                "test_positives": sum(1 for s in test if s.outcome),
            },
        ),
    )
