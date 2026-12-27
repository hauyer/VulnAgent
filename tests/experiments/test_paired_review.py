"""Offline examples for paired decisions, abstentions and missing measurements."""
from dataclasses import replace

import pytest

from experiments.ablation.paired_review import (
    ReviewObservation,
    cost_summary,
    evaluate_change,
    paired_review,
    project_aggregate,
    protocol_identity,
    transition_counts,
    transition_metrics,
)


def example(name, expected, approved, project="totals"):
    return ReviewObservation(project, name, "a" * 64, expected, approved)



def test_separate_regression_and_missing_evidence():
    old = [example("wrong", False, True), example("right", True, True),
           example("missing", False, None), example("abstained", True, True)]
    new = [replace(old[0], approved=False), replace(old[1], approved=False),
           old[2], replace(old[3], approved=None)]
    group = paired_review(old, reversed(new), development_projects=["other"])
    assert group["project_split_checked"]
    result = group["projects"]["totals"]
    assert result["corrected"] == result["regressed"] == 1
    assert result["both_unknown"] == result["correct_to_unknown"] == 1
    assert result["after"]["false_approvals"] == 0
    assert result["after"]["false_blocks"] == 1
    assert result["after"]["human_minutes_per_correct"] is None
    assert result["after"]["adopted_rate"] is None


def test_cost_includes_unproductive_work_and_reports_coverage():
    item = replace(example("A", True, True), model_cost=1, human_minutes=2, adopted=True)
    second = replace(item, case_id="B", model_cost=3, approved=None, adopted=False)
    result = paired_review([item, second], [second, item])["overall"]["after"]
    assert result["model_cost_per_correct"] == 4
    assert result["human_minutes_per_correct"] == 4
    assert result["adopted_rate"] == 0.5
    assert result["degraded_rate"] is None


def test_reject_mismatches_instead_of_dropping_rows():
    item = example("A", True, True)
    for second in ([], [item, item], [replace(item, input_sha256="b" * 64)],
                   [replace(item, expected=False)], [replace(item, model_cost=-1)]):
        with pytest.raises(ValueError):
            paired_review([item], second)
    with pytest.raises(ValueError, match="overlap"):
        paired_review([item], [item], development_projects=["TOTALS"])

def _pair(before, after_spec):
    return [
        (example(f"c{index}", expected, before_state), example(f"c{index}", expected, after))
        for index, (expected, before_state, after) in enumerate(after_spec)
    ]


def test_full_nine_cell_transition_matrix():
    # (expected, before approved, after approved) -> one cell per transition.
    cases = [
        (True, True, True),        # correct -> correct
        (True, True, False),       # correct -> wrong
        (True, True, None),        # correct -> unknown
        (True, False, True),       # wrong -> correct
        (True, False, False),      # wrong -> wrong
        (True, False, None),       # wrong -> unknown
        (True, None, True),        # unknown -> correct
        (True, None, False),       # unknown -> wrong
        (True, None, None),        # unknown -> unknown
    ]
    table = transition_counts(_pair(None, cases))
    assert table["correct"] == {"correct": 1, "wrong": 1, "unknown": 1}
    assert table["wrong"] == {"correct": 1, "wrong": 1, "unknown": 1}
    assert table["unknown"] == {"correct": 1, "wrong": 1, "unknown": 1}
    metrics = transition_metrics(table)
    assert metrics["n"] == 9
    assert metrics["corrected"] == 1
    assert metrics["regressed"] == 1
    assert metrics["newly_correct"] == 1
    assert metrics["lost_correct"] == 1
    assert metrics["wrong_to_unknown"] == 1
    assert metrics["net_correct_gain"] == 0
    assert metrics["correction_rate"] == pytest.approx(1 / 3)
    assert metrics["regression_rate"] == pytest.approx(1 / 3)
    assert metrics["decision_coverage"] == pytest.approx(6 / 9)


def test_metrics_without_denominator_are_none():
    empty = {"correct": {"correct": 0, "wrong": 0, "unknown": 0},
             "wrong": {"correct": 0, "wrong": 0, "unknown": 0},
             "unknown": {"correct": 0, "wrong": 0, "unknown": 0}}
    metrics = transition_metrics(empty)
    assert metrics["n"] == 0
    assert metrics["correction_rate"] is None
    assert metrics["regression_rate"] is None
    assert metrics["decision_coverage"] is None


def test_metrics_reject_non_matrix_input():
    with pytest.raises(ValueError):
        transition_metrics({"correct": {"correct": 1}})
    with pytest.raises(ValueError):
        transition_metrics({"correct": {"correct": -1, "wrong": 0, "unknown": 0},
                            "wrong": {"correct": 0, "wrong": 0, "unknown": 0},
                            "unknown": {"correct": 0, "wrong": 0, "unknown": 0}})


def test_paired_review_exposes_transitions_and_protocol_identity():
    old = [example("a", True, True), example("b", False, True)]
    new = [replace(old[0], approved=False), replace(old[1], approved=False)]
    group = paired_review(old, new)
    transitions = group["overall"]["transitions"]
    assert transitions["correct"]["wrong"] == 1
    assert transitions["wrong"]["correct"] == 1
    assert group["overall_balance"]["micro_accuracy"] == pytest.approx(0.5)
    identity = group["protocol_identity"]
    assert len(identity) == 64
    assert identity == paired_review(list(reversed(old)), new)["protocol_identity"]


def test_protocol_identity_changes_with_samples_not_with_decisions():
    old = [example("a", True, True), example("b", False, True)]
    new = [replace(row, approved=False) for row in old]
    first = protocol_identity(old)
    assert first == protocol_identity(new)
    assert first != protocol_identity(old[:1])
    assert first != protocol_identity([replace(old[0], input_sha256="b" * 64), old[1]])
    with pytest.raises(ValueError):
        protocol_identity([])


def test_macro_accuracy_is_not_dominated_by_large_projects():
    big = [example(f"big{index}", True, True, project="big") for index in range(90)]
    big += [example(f"bigw{index}", True, False, project="big") for index in range(10)]
    small = [example(f"small{index}", True, False, project="small") for index in range(8)]
    small += [example(f"smalls{index}", True, True, project="small") for index in range(2)]
    balance = project_aggregate({"big": big, "small": small})
    assert balance["project_count"] == 2
    assert balance["micro_accuracy"] == pytest.approx(92 / 110)
    assert balance["macro_project_accuracy"] == pytest.approx((0.9 + 0.2) / 2)
    assert balance["worst_project_accuracy"] == pytest.approx(0.2)
    assert balance["projects"]["small"]["false_block_rate"] == pytest.approx(0.8)


def test_cost_summary_requires_complete_measurement():
    rows = [replace(example("a", True, True), model_cost=1.0, human_minutes=2.0),
            replace(example("b", True, True), model_cost=3.0)]
    partial = cost_summary(rows)
    assert partial["human_coverage"] == pytest.approx(0.5)
    assert partial["model_total"] == 4.0
    assert partial["human_total"] is None
    assert partial["complete"] is False
    rows[1] = replace(rows[1], human_minutes=4.0)
    complete = cost_summary(rows)
    assert complete["model_total"] == 4.0
    assert complete["human_total"] == 6.0
    assert complete["model_per_correct"] == 2.0
    assert complete["complete"] is True


def test_evaluate_change_matches_transition_arithmetic_and_names_new_false_approval():
    labels = [(True, True, True), (False, True, False), (True, None, True),
              (False, False, True), (True, True, None), (False, True, False),
              (True, False, False), (False, None, None)]

    def arm(slot):
        return [ReviewObservation(
            project="invoice" if index < 4 else "calendar",
            case_id=str(index), input_sha256="a" * 64,
            expected=row[0], approved=row[slot],
            model_cost=float(slot), human_minutes=1.0,
        ) for index, row in enumerate(labels)]

    result = evaluate_change(
        arm(1), arm(2), development_projects={"toy-dev"},
        cost_unit="USD", measurement_scope="model-only",
    )
    assert result["net_gain"] == 1
    assert result["net_gain"] == result["new_correct"] - result["old_correct"]
    assert result["new_false_approvals"] == 1
    assert result["new_false_approvals_ids"] == [("invoice", "3")]
    assert result["delta_cost"] == 8.0
    assert result["incremental_cost_per_net_correct"] == 8.0


def test_evaluate_change_never_invents_cost_comparability():
    rows = [example("a", True, True), example("b", False, False)]
    with pytest.raises(ValueError, match="no_development_manifest"):
        evaluate_change(rows, rows, development_projects=set())
    missing = evaluate_change(
        rows, rows, development_projects={"dev"},
        cost_unit="USD", measurement_scope="model-only")
    assert missing["delta_cost"] is None
    assert missing["cost_status"] == "incomplete"
    priced = [replace(row, model_cost=1.0) for row in rows]
    unlabeled = evaluate_change(
        priced, priced, development_projects={"dev"},
        cost_unit="", measurement_scope="model-only")
    assert unlabeled["delta_cost"] is None
    assert unlabeled["cost_status"] == "not_comparable"
