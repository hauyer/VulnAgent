"""Offline paired review metrics for pre-labelled records. No execution or inference."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from math import isfinite
from typing import Iterable

#: Three observable decision states.  ``unknown`` is a real outcome (the
#: system abstained), never folded into "wrong".
CORRECT = "correct"
WRONG = "wrong"
UNKNOWN = "unknown"
STATES = (CORRECT, WRONG, UNKNOWN)

#: Frozen protocol identity schema; bump when the paired-evaluation contract
#: changes so batches with different protocols can never be pooled silently.
PROTOCOL_SCHEMA = "paired-review-protocol/1"


@dataclass(frozen=True, slots=True)
class ReviewObservation:
    """A decision observed for one frozen example, with optional measured costs."""

    project: str
    case_id: str
    input_sha256: str
    expected: bool
    approved: bool | None
    model_cost: float | None = None
    human_minutes: float | None = None
    adopted: bool | None = None
    degraded: bool | None = None


def _index(rows: Iterable[ReviewObservation]) -> dict[tuple[str, str], ReviewObservation]:
    result = {}
    for row in rows:
        key = (row.project.strip().casefold(), row.case_id.strip())
        if not all(key) or key in result:
            raise ValueError("missing or duplicate project/case key")
        if len(row.input_sha256) != 64 or set(row.input_sha256) - set("0123456789abcdef"):
            raise ValueError("expected a canonical SHA-256 digest")
        if type(row.expected) is not bool or any(
            item is not None and type(item) is not bool for item in (row.approved, row.adopted, row.degraded)
        ):
            raise ValueError("expected explicit boolean observations")
        for measure in (row.model_cost, row.human_minutes):
            if measure is not None and (type(measure) not in (int, float) or not isfinite(measure) or measure < 0):
                raise ValueError("invalid cost or time")
        result[key] = row
    return result


def _summarize(rows: list[ReviewObservation]) -> dict:
    correct = sum(row.expected is row.approved for row in rows)
    result = {
        "n": len(rows), "correct": correct, "unknown": sum(row.approved is None for row in rows),
        "expected_positive": sum(row.expected for row in rows),
        "expected_negative": sum(not row.expected for row in rows),
        "false_approvals": sum(not row.expected and row.approved is True for row in rows),
        "false_blocks": sum(row.expected and row.approved is False for row in rows),
    }
    for key in ("model_cost", "human_minutes", "adopted", "degraded"):
        values = [getattr(r, key) for r in rows if getattr(r, key) is not None]
        result[key + "_observed"] = len(values)
        if key in ("adopted", "degraded"):
            result[key + "_rate"] = sum(values) / len(values) if values else None
        else:
            result[key + "_per_correct"] = sum(values) / correct if correct and len(values) == len(rows) else None
    return result


def _state(row: ReviewObservation) -> str:
    if row.approved is None:
        return UNKNOWN
    return CORRECT if row.approved == row.expected else WRONG


def transition_counts(pairs: Iterable[tuple[ReviewObservation, ReviewObservation]]) -> dict:
    """Full 3x3 decision transition matrix (before -> after)."""
    table = {before: {after: 0 for after in STATES} for before in STATES}
    for before, after in pairs:
        table[_state(before)][_state(after)] += 1
    return table


def transition_metrics(table: dict) -> dict:
    """Correction / regression / coverage rates derived from one matrix.

    A falling error count is not evidence of a better system on its own: errors
    can simply be converted into abstentions.  These metrics keep the two
    separate and return ``None`` where the denominator does not exist.
    """
    if set(table) != set(STATES) or any(set(row) != set(STATES) for row in table.values()):
        raise ValueError("transition table must be a 3x3 correct/wrong/unknown matrix")
    if any(type(value) is not int or value < 0 for row in table.values() for value in row.values()):
        raise ValueError("transition counts must be non-negative integers")
    total = sum(sum(row.values()) for row in table.values())
    corrected = table[WRONG][CORRECT]
    regressed = table[CORRECT][WRONG]
    newly_correct = table[UNKNOWN][CORRECT]
    lost_correct = table[CORRECT][UNKNOWN]
    wrong_to_unknown = table[WRONG][UNKNOWN]
    old_wrong = sum(table[WRONG].values())
    old_correct = sum(table[CORRECT].values())
    new_unknown = sum(row[UNKNOWN] for row in table.values())
    false_approval_pairs = table[CORRECT][WRONG] + table[UNKNOWN][WRONG]
    return {
        "n": total,
        "corrected": corrected,
        "regressed": regressed,
        "newly_correct": newly_correct,
        "lost_correct": lost_correct,
        "wrong_to_unknown": wrong_to_unknown,
        "net_correct_gain": corrected + newly_correct - regressed - lost_correct,
        "correction_rate": corrected / old_wrong if old_wrong else None,
        "regression_rate": regressed / old_correct if old_correct else None,
        "decision_coverage": (total - new_unknown) / total if total else None,
        "unknown_rate": new_unknown / total if total else None,
        "wrong_to_unknown_rate": wrong_to_unknown / old_wrong if old_wrong else None,
        "net_vs_unknown": false_approval_pairs,
    }


def _accuracy(rows: list[ReviewObservation]) -> dict:
    total = len(rows)
    correct = sum(row.expected is row.approved for row in rows)
    decided = sum(row.approved is not None for row in rows)
    negatives = sum(not row.expected for row in rows)
    positives = sum(row.expected for row in rows)
    return {
        "n": total,
        "accuracy": correct / total if total else None,
        "decision_coverage": decided / total if total else None,
        "unknown_rate": (total - decided) / total if total else None,
        "false_approval_rate": (
            sum(not row.expected and row.approved is True for row in rows) / negatives
            if negatives else None
        ),
        "false_block_rate": (
            sum(row.expected and row.approved is False for row in rows) / positives
            if positives else None
        ),
    }


def project_aggregate(by_project: dict[str, list[ReviewObservation]]) -> dict:
    """Micro vs macro accuracy: a few large projects cannot hide a regression."""
    merged = [row for rows in by_project.values() for row in rows]
    micro = _accuracy(merged)
    per_project = {name: _accuracy(rows) for name, rows in sorted(by_project.items()) if rows}
    accuracies = [item["accuracy"] for item in per_project.values() if item["accuracy"] is not None]
    return {
        "project_count": len(per_project),
        "micro_accuracy": micro["accuracy"],
        "macro_project_accuracy": sum(accuracies) / len(accuracies) if accuracies else None,
        "worst_project_accuracy": min(accuracies) if accuracies else None,
        "best_project_accuracy": max(accuracies) if accuracies else None,
        "unknown_rate": micro["unknown_rate"],
        "false_approval_rate": micro["false_approval_rate"],
        "false_block_rate": micro["false_block_rate"],
        "projects": per_project,
    }


def cost_summary(rows: list[ReviewObservation]) -> dict:
    """Cost/time completeness: totals only where every row actually measured it."""
    total = len(rows)
    result: dict = {"n": total}
    for key, label in (("model_cost", "model"), ("human_minutes", "human")):
        values = [getattr(row, key) for row in rows if getattr(row, key) is not None]
        correct = sum(row.expected is row.approved for row in rows)
        result[f"{label}_observed"] = len(values)
        result[f"{label}_coverage"] = len(values) / total if total else None
        result[f"{label}_total"] = sum(values) if len(values) == total and total else None
        result[f"{label}_per_correct"] = (
            sum(values) / correct if correct and len(values) == total and total else None
        )
    result["complete"] = bool(
        total and result["model_coverage"] == 1.0 and result["human_coverage"] == 1.0
    )
    return result


def protocol_identity(rows: Iterable[ReviewObservation], *, label: str = "") -> str:
    """Stable identity of the frozen evaluation protocol for one batch.

    Two batches may only be compared when their sample list (case ids, input
    digests, reference labels) and schema are identical; the digest makes that
    check possible instead of comparing free-form descriptions.
    """
    entries = []
    for row in rows:
        entries.append({
            "project": row.project.strip().casefold(),
            "case_id": row.case_id.strip(),
            "input_sha256": row.input_sha256,
            "expected": bool(row.expected),
        })
    entries.sort(key=lambda item: (item["project"], item["case_id"]))
    if not entries:
        raise ValueError("protocol identity requires samples")
    payload = {
        "schema": PROTOCOL_SCHEMA,
        "label": str(label or ""),
        "samples": entries,
    }
    encoded = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()



def paired_review(
    baseline: Iterable[ReviewObservation], current: Iterable[ReviewObservation], *,
    development_projects: Iterable[str] | None = None,
) -> dict:
    """Require identical paired inputs. Check project separation when a split is supplied."""
    left, right = _index(baseline), _index(current)
    if not left or left.keys() != right.keys():
        raise ValueError("empty or unpaired comparison")
    projects = {p for p, _ in left}
    development = {name.strip().casefold() for name in (development_projects or ())}
    if projects.intersection(development):
        raise ValueError("development and evaluation projects overlap")
    for key, row in left.items():
        other = right[key]
        if (row.expected, row.input_sha256) != (other.expected, other.input_sha256):
            raise ValueError("different input or reference label")

    def compare(keys):
        pairs = [(left[k], right[k]) for k in keys]
        table = transition_counts(pairs)
        return {
            "before": _summarize([a for a, _ in pairs]),
            "after": _summarize([b for _, b in pairs]),
            "corrected": sum(a.approved is not None and a.approved != a.expected
                             and b.approved == b.expected for a, b in pairs),
            "regressed": sum(a.approved == a.expected and b.approved is not None
                             and b.approved != b.expected for a, b in pairs),
            "correct_to_unknown": sum(a.approved == a.expected and b.approved is None for a, b in pairs),
            "unknown_to_correct": sum(a.approved is None and b.approved == b.expected for a, b in pairs),
            "both_unknown": sum(a.approved is None and b.approved is None for a, b in pairs),
            "transitions": table,
            "transitions_metrics": transition_metrics(table),
            "cost": cost_summary([b for _, b in pairs]),
        }

    project_keys = {p: [k for k in sorted(left) if k[0] == p] for p in sorted(projects)}
    return {
        "project_split_checked": bool(development),
        "protocol_identity": protocol_identity([left[k] for k in sorted(left)]),
        "overall": compare(sorted(left)),
        "overall_balance": project_aggregate(
            {p: [left[k] for k in keys] for p, keys in project_keys.items()}
        ),
        "after_balance": project_aggregate(
            {p: [right[k] for k in keys] for p, keys in project_keys.items()}
        ),
        "projects": {p: compare(keys) for p, keys in project_keys.items()},
    }


def evaluate_change(
    baseline: Iterable[ReviewObservation],
    current: Iterable[ReviewObservation],
    *,
    development_projects: Iterable[str],
    cost_unit: str = "",
    measurement_scope: str = "",
) -> dict:
    """Offline release comparison with explicit, non-poolable cost status.

    This is a thin reporting layer over :func:`paired_review`; it does not define
    a second scorer.  A cost conclusion is only emitted when every row on both
    arms measured the same unit inside the same declared scope.  When the
    protocol, labels or cost boundary cannot be aligned, the corresponding
    fields are ``None`` instead of being imputed from the other arm.
    """

    development = {str(name).strip() for name in development_projects or ()}
    if not development or any(not name for name in development):
        raise ValueError("no_development_manifest")
    old_rows = list(baseline)
    new_rows = list(current)
    result = paired_review(
        old_rows, new_rows, development_projects=development)
    totals = result["overall"]
    gain = totals["transitions_metrics"]["net_correct_gain"]
    if gain != totals["after"]["correct"] - totals["before"]["correct"]:
        raise ValueError("transition_mismatch")

    old_wrong = {
        (row.project.strip().casefold(), row.case_id.strip())
        for row in old_rows if not row.expected and row.approved is True
    }
    new_wrong = {
        (row.project.strip().casefold(), row.case_id.strip())
        for row in new_rows if not row.expected and row.approved is True
    }
    old_correct = {
        (row.project.strip().casefold(), row.case_id.strip())
        for row in old_rows if row.expected and row.approved is True
    }
    new_correct = {
        (row.project.strip().casefold(), row.case_id.strip())
        for row in new_rows if row.expected and row.approved is True
    }
    all_rows = [*old_rows, *new_rows]
    complete = bool(all_rows) and all(
        row.model_cost is not None for row in all_rows)
    comparable = bool(
        complete and str(cost_unit).strip() and str(measurement_scope).strip())
    delta_cost = (
        sum(row.model_cost for row in new_rows)
        - sum(row.model_cost for row in old_rows)
        if comparable else None
    )
    return {
        "protocol": result["protocol_identity"],
        "project_split_checked": result["project_split_checked"],
        "matrix": totals["transitions"],
        "old_correct": totals["before"]["correct"],
        "new_correct": totals["after"]["correct"],
        "net_gain": gain,
        "new_false_approvals": len(new_wrong - old_wrong),
        "new_false_approvals_ids": sorted(new_wrong - old_wrong),
        "recovered_false_approvals": len(old_wrong - new_wrong),
        "lost_true_approvals": len(old_correct - new_correct),
        "delta_cost": delta_cost,
        "cost_status": "complete" if comparable else (
            "incomplete" if not complete else "not_comparable"),
        "cost_unit": str(cost_unit).strip() if comparable else None,
        "measurement_scope": (
            str(measurement_scope).strip() if comparable else None),
        "incremental_cost_per_net_correct": (
            delta_cost / gain if delta_cost is not None and gain > 0 else None),
        "new_accuracy_by_project": result["after_balance"]["projects"],
        "overall": {
            "before": totals["before"],
            "after": totals["after"],
            "transitions_metrics": totals["transitions_metrics"],
        },
    }
