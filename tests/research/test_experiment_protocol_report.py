"""Synthetic contract tests for the versioned internal experiment report."""

from __future__ import annotations

import copy
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "experiments" / "research"))

from experiment_report import (  # noqa: E402
    SCHEMA_VERSION,
    build_experiment_report,
    render_markdown,
    validate_experiment,
)


def _experiment(*, design: str = "independent") -> dict:
    control = {"target_id": "fixture-parser", "build_sha256": "build-A"}
    treatment = dict(control)
    treatment["harness_sha256"] = "harness-B"
    runs = []
    for index, arm in enumerate(("baseline", "treatment")):
        for repeat in range(2):
            identity = dict(control if arm == "baseline" else treatment)
            if design == "paired":
                identity["pair_seed"] = repeat + 1
            run = {
                "run_id": f"{arm}-{repeat}", "arm": arm,
                "case_id": "fresh-fixture",
                "status": "completed", "identity": identity,
                "budget": {"wallclock_seconds": 30},
                "metrics": {"ft_features": float(100 + index * 20 + repeat)},
                "artifact_sha256": {"report.json": ("a" if arm == "baseline" else "b") * 64},
            }
            if design == "paired":
                run["pair_id"] = f"pair-{repeat}"
            runs.append(run)
    return {
        "schema_version": SCHEMA_VERSION,
        "experiment_id": "synthetic-protocol-contract",
        "registered_at": "2026-10-27T00:00:00+00:00",
        "fresh_case_required": True,
        "protocol": {
            "design": design,
            "arms": {"control": "baseline", "treatment": "treatment"},
            "primary_metric": {"name": "ft_features", "unit": "features", "direction": "maximize"},
            "planned_repeats_per_arm": 2,
            "controlled_fields": ["identity.target_id", "identity.build_sha256", "budget.wallclock_seconds"],
            "variant_fields": ["identity.harness_sha256"],
        },
        "case_ledger": [{
            "case_id": "fresh-fixture", "prior_status": "unseen",
            "authorization_status": "authorized", "selected": True,
            "post_status": "consumed",
        }],
        "runs": runs,
    }


def test_independent_report_keeps_small_sample_inference_unknown() -> None:
    report = build_experiment_report(_experiment())

    assert report["identity_comparable"] is True
    assert report["causal_comparison_eligible"] is False
    assert report["identity_comparable"] is True
    assert "underpowered" in report["comparison_eligibility_reasons"][-1]
    assert report["comparison"]["design"] == "independent"
    assert report["comparison"]["inferential_test_computable"] is False
    assert report["comparison"]["p_value_two_sided"] is None
    assert report["arms"]["baseline"]["primary_metric"]["n"] == 2
    assert report["arms"]["baseline"]["primary_metric"]["mean_ci95"] is not None


def test_paired_design_uses_pair_units_and_reports_difference() -> None:
    report = build_experiment_report(_experiment(design="paired"))

    assert report["comparison"]["design"] == "paired"
    assert report["comparison"]["matched_pairs_with_metric"] == 2
    assert report["comparison"]["median_difference_treatment_minus_control"] == 20.0
    assert report["comparison"]["p_value_two_sided"] is None


def test_metric_direction_controls_which_arm_is_better() -> None:
    data = _experiment()
    data["protocol"]["primary_metric"]["direction"] = "minimize"
    for run in data["runs"]:
        run["metrics"]["ft_features"] = 100.0 if run["arm"] == "baseline" else 50.0

    report = build_experiment_report(data)

    assert report["comparison"]["direction"] == "treatment_lower"
    assert report["comparison"]["metric_direction"] == "minimize"
    assert report["comparison"]["treatment_better_by_metric_direction"] is True


def test_missing_metric_and_failed_run_remain_in_failure_denominator() -> None:
    data = _experiment()
    failed = data["runs"][-1]
    failed["status"] = "failed"
    failed["failure_class"] = "runner_timeout"
    failed["metrics"] = {}

    report = build_experiment_report(data)
    treatment = report["arms"]["treatment"]
    assert treatment["planned_or_recorded_runs"] == 2
    assert treatment["completed_with_metric"] == 1
    assert treatment["failed_or_skipped_or_missing_metric"] == 1
    assert treatment["failure_or_missing_rate"] == 0.5
    assert treatment["runs"][-1]["value"] is None


def test_identity_mismatch_blocks_causal_comparison_but_keeps_descriptives() -> None:
    data = _experiment()
    data["runs"][1]["identity"]["build_sha256"] = "different-build"

    report = build_experiment_report(data)
    assert report["identity_comparable"] is False
    assert report["causal_comparison_eligible"] is False
    assert any("build_sha256" in item for item in report["identity_issues"])
    assert report["arms"]["baseline"]["primary_metric"]["mean"] is not None


def test_post_run_identity_or_budget_drift_blocks_comparison() -> None:
    data = _experiment()
    run = data["runs"][0]
    run["post_identity"] = dict(run["identity"], build_sha256="changed-after-run")
    run["budget"].update({"mutation_count": 8, "actual_mutation_count": 7})

    report = build_experiment_report(data)

    assert report["causal_comparison_eligible"] is False
    assert any("changed during the run" in item for item in report["identity_issues"])
    assert any("actual mutation count differs" in item for item in report["identity_issues"])


def test_treatment_delivery_gate_requires_validated_helper_output() -> None:
    data = _experiment()
    data["protocol"]["treatment_delivery_gate"] = {
        "arm": "treatment",
        "required_metrics": {"local_fact_helper_validated_count": 1},
    }
    for run in data["runs"]:
        if run["arm"] == "treatment":
            run["metrics"]["local_fact_helper_validated_count"] = 1

    delivered = build_experiment_report(data)
    assert delivered["treatment_delivery"]["status"] == "delivered"
    assert delivered["treatment_delivery"]["eligible"] is True

    data["runs"][-1]["metrics"]["local_fact_helper_validated_count"] = 0
    not_delivered = build_experiment_report(data)
    assert not_delivered["treatment_delivery"]["status"] == "not_delivered"
    assert not_delivered["treatment_delivery"]["eligible"] is False
    assert not_delivered["causal_comparison_eligible"] is False
    assert any("treatment delivery gate" in item
               for item in not_delivered["comparison_eligibility_reasons"])


def test_treatment_delivery_gate_requires_positive_metric_minimum() -> None:
    data = _experiment()
    data["protocol"]["treatment_delivery_gate"] = {
        "arm": "treatment", "required_metrics": {"helper_calls": 0},
    }
    with pytest.raises(ValueError, match="positive integer minima"):
        validate_experiment(data)


def test_unknown_control_identity_and_missing_artifact_hash_are_explicit() -> None:
    data = _experiment()
    data["runs"][0]["identity"]["build_sha256"] = None
    data["runs"][0]["artifact_sha256"] = {}

    report = build_experiment_report(data)
    assert report["causal_comparison_eligible"] is False
    assert any("identity 'identity.build_sha256' is unknown" in item for item in report["identity_issues"])
    assert any("no artifact hashes" in item for item in report["identity_issues"])


def test_fresh_case_cannot_be_selected_if_previously_consumed() -> None:
    data = _experiment()
    data["case_ledger"][0]["prior_status"] = "consumed"

    with pytest.raises(ValueError, match="previously consumed"):
        validate_experiment(data)


def test_selected_case_must_be_authorized() -> None:
    data = _experiment()
    data["case_ledger"][0]["authorization_status"] = "pending"

    with pytest.raises(ValueError, match="must be authorized"):
        validate_experiment(data)


def test_registration_timestamp_requires_timezone() -> None:
    data = _experiment()
    data["registered_at"] = "2026-10-27T00:00:00"

    with pytest.raises(ValueError, match="include a timezone"):
        validate_experiment(data)


def test_markdown_report_states_unknown_and_design() -> None:
    report = build_experiment_report(_experiment())
    markdown = render_markdown(report)

    assert "Design: `independent`" in markdown
    assert "Mean 95% CI" in markdown
    assert "Treatment delivery: `not_required`" in markdown
    assert "not evidence of vulnerability discovery" in markdown


def test_input_is_not_mutated() -> None:
    data = _experiment()
    before = copy.deepcopy(data)
    build_experiment_report(data)
    assert data == before

