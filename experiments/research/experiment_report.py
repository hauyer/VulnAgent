"""Validate and report versioned research experiments.

The report keeps execution failures and missing measurements in the denominator,
checks declared control identities before describing an arm comparison, and
uses the repository's single authoritative statistical implementation. It
never interprets a missing metric as zero.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import random
import re
import statistics
import sys
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = REPO_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from vulnagent.fuzz.stats_report import compare_arms, compare_paired  # noqa: E402

SCHEMA_VERSION = "vulnagent.experiment/1"
_DESIGNS = {"independent", "paired"}
_RUN_STATUSES = {"planned", "running", "completed", "failed", "skipped"}
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

COVERAGE_METRIC_NOTE = (
    "ft is LLVM's composite features signal, not source edges/functions/"
    "vulns; ft, libFuzzer self-reported cov and independently measured "
    "llvm-cov are reported as separate columns."
)


def coverage_columns(*, ft: float | None = None,
                    cov_libfuzzer: float | None = None,
                    llvm_cov: float | None = None) -> dict[str, Any]:
    """Return three coverage measures in separate, never-mixed columns."""
    return {
        "ft_features": ft,
        "cov_self_reported": cov_libfuzzer,
        "llvm_cov_measured": llvm_cov,
        "metric_note": COVERAGE_METRIC_NOTE,
    }


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(float(value))


def _field(obj: Any, dotted_path: str) -> Any:
    value = obj
    for part in dotted_path.split("."):
        if not isinstance(value, dict) or part not in value:
            return None
        value = value[part]
    return value


def validate_experiment(data: Any) -> dict[str, Any]:
    """Validate the stable protocol envelope and return a defensive copy.

    Unknown identity values are represented by JSON ``null`` and surfaced as
    report limitations. Invalid structure or contradictory case authorization
    is rejected before statistics are computed.
    """
    if not isinstance(data, dict):
        raise ValueError("experiment must be a JSON object")
    obj = json.loads(json.dumps(data))
    if obj.get("schema_version") != SCHEMA_VERSION:
        raise ValueError(f"schema_version must be {SCHEMA_VERSION!r}")
    if not isinstance(obj.get("experiment_id"), str) or not obj["experiment_id"].strip():
        raise ValueError("experiment_id must be a non-empty string")
    registered_at = obj.get("registered_at")
    if not isinstance(registered_at, str) or not registered_at.strip():
        raise ValueError("registered_at must be an ISO-8601 timestamp")
    try:
        registered_time = datetime.fromisoformat(registered_at.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("registered_at must be an ISO-8601 timestamp") from exc
    if registered_time.utcoffset() is None:
        raise ValueError("registered_at must include a timezone")
    protocol = obj.get("protocol")
    if not isinstance(protocol, dict):
        raise ValueError("protocol must be an object")
    if protocol.get("design") not in _DESIGNS:
        raise ValueError("protocol.design must be 'independent' or 'paired'")
    arms = protocol.get("arms")
    if (not isinstance(arms, dict) or
            not all(isinstance(arms.get(k), str) and arms[k].strip()
                    for k in ("control", "treatment")) or
            arms["control"] == arms["treatment"]):
        raise ValueError("protocol.arms must name distinct control and treatment arms")
    metric = protocol.get("primary_metric")
    if not isinstance(metric, dict) or not isinstance(metric.get("name"), str) or not metric["name"].strip():
        raise ValueError("protocol.primary_metric.name is required")
    if metric.get("direction") not in {"maximize", "minimize"}:
        raise ValueError("protocol.primary_metric.direction must be maximize or minimize")
    planned = protocol.get("planned_repeats_per_arm")
    if not isinstance(planned, int) or isinstance(planned, bool) or planned < 1:
        raise ValueError("protocol.planned_repeats_per_arm must be a positive integer")
    controls = protocol.get("controlled_fields")
    if not isinstance(controls, list) or not controls or any(not isinstance(x, str) or not x for x in controls):
        raise ValueError("protocol.controlled_fields must list fields that must match")
    if len(controls) != len(set(controls)):
        raise ValueError("protocol.controlled_fields must not contain duplicates")
    variants = protocol.get("variant_fields", [])
    if not isinstance(variants, list) or any(not isinstance(x, str) or not x for x in variants):
        raise ValueError("protocol.variant_fields must be a list of field paths")
    if set(controls) & set(variants):
        raise ValueError("a field cannot be both controlled and an intended variant")
    delivery_gate = protocol.get("treatment_delivery_gate")
    if delivery_gate is not None:
        if not isinstance(delivery_gate, dict):
            raise ValueError("protocol.treatment_delivery_gate must be an object")
        if delivery_gate.get("arm") not in {arms["control"], arms["treatment"]}:
            raise ValueError("protocol.treatment_delivery_gate.arm must name a declared arm")
        requirements = delivery_gate.get("required_metrics")
        if not isinstance(requirements, dict) or not requirements:
            raise ValueError("protocol.treatment_delivery_gate.required_metrics must be a non-empty object")
        for name, minimum in requirements.items():
            if (not isinstance(name, str) or not name.strip()
                    or not isinstance(minimum, int) or isinstance(minimum, bool)
                    or minimum < 1):
                raise ValueError("treatment delivery metrics need non-empty names and positive integer minima")

    ledger = obj.get("case_ledger")
    if not isinstance(ledger, list):
        raise ValueError("case_ledger must be a list")
    ledger_by_id: dict[str, dict[str, Any]] = {}
    for item in ledger:
        if not isinstance(item, dict) or not isinstance(item.get("case_id"), str) or not item["case_id"].strip():
            raise ValueError("each case_ledger entry needs a case_id")
        case_id = item["case_id"]
        if case_id in ledger_by_id:
            raise ValueError(f"duplicate case_ledger case_id: {case_id}")
        if item.get("prior_status") not in {"unseen", "consumed", "unknown"}:
            raise ValueError(f"case {case_id}: prior_status must be unseen, consumed, or unknown")
        if item.get("authorization_status") not in {"authorized", "unauthorized", "pending"}:
            raise ValueError(f"case {case_id}: invalid authorization_status")
        if not isinstance(item.get("selected"), bool):
            raise ValueError(f"case {case_id}: selected must be boolean")
        if item.get("post_status") not in {"selected", "consumed", "excluded"}:
            raise ValueError(f"case {case_id}: post_status must be selected, consumed, or excluded")
        if item["selected"] and item["authorization_status"] != "authorized":
            raise ValueError(f"case {case_id}: selected case must be authorized")
        if item["selected"] and item["post_status"] == "excluded":
            raise ValueError(f"case {case_id}: selected case cannot have post_status=excluded")
        if obj.get("fresh_case_required", False) and item["selected"] and item["prior_status"] != "unseen":
            raise ValueError(f"case {case_id}: fresh-case experiment selected a previously consumed/unknown case")
        ledger_by_id[case_id] = item

    runs = obj.get("runs")
    if not isinstance(runs, list):
        raise ValueError("runs must be a list")
    seen_run_ids: set[str] = set()
    for run in runs:
        if not isinstance(run, dict):
            raise ValueError("each run must be an object")
        run_id = run.get("run_id")
        if not isinstance(run_id, str) or not run_id.strip() or run_id in seen_run_ids:
            raise ValueError("run_id must be a unique non-empty string")
        seen_run_ids.add(run_id)
        if run.get("arm") not in {arms["control"], arms["treatment"]}:
            raise ValueError(f"run {run_id}: arm is not declared in protocol")
        if run.get("status") not in _RUN_STATUSES:
            raise ValueError(f"run {run_id}: invalid status")
        case_id = run.get("case_id")
        if not isinstance(case_id, str) or case_id not in ledger_by_id:
            raise ValueError(f"run {run_id}: case_id must refer to case_ledger")
        if not ledger_by_id[case_id]["selected"]:
            raise ValueError(f"run {run_id}: case was not selected in case_ledger")
        if run["status"] in {"completed", "failed"} and ledger_by_id[case_id]["post_status"] != "consumed":
            raise ValueError(f"run {run_id}: executed case must be marked consumed")
        if run["status"] == "running" and ledger_by_id[case_id]["post_status"] != "consumed":
            raise ValueError(f"run {run_id}: started case must be marked consumed")
        if protocol["design"] == "paired" and (not isinstance(run.get("pair_id"), str) or not run["pair_id"].strip()):
            raise ValueError(f"run {run_id}: paired design requires pair_id")
        if not isinstance(run.get("identity"), dict) or not isinstance(run.get("budget"), dict):
            raise ValueError(f"run {run_id}: identity and budget objects are required")
        if not isinstance(run.get("metrics", {}), dict):
            raise ValueError(f"run {run_id}: metrics must be an object")
        if not isinstance(run.get("artifact_sha256", {}), dict):
            raise ValueError(f"run {run_id}: artifact_sha256 must be an object")
        for artifact, digest in run.get("artifact_sha256", {}).items():
            if not isinstance(artifact, str) or not artifact or not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest):
                raise ValueError(f"run {run_id}: artifact hashes must be lowercase SHA-256 values")
    return obj


def _describe(values: list[float], *, seed_material: str) -> dict[str, Any]:
    if not values:
        return {"n": 0, "mean": None, "median": None, "sample_sd": None,
                "min": None, "max": None, "mean_ci95": None, "median_ci95": None}
    mean = statistics.fmean(values)
    sd = statistics.stdev(values) if len(values) > 1 else None
    if len(values) < 2:
        mean_ci = median_ci = None
    else:
        seed = int(hashlib.sha256(seed_material.encode("utf-8")).hexdigest()[:16], 16)
        rng = random.Random(seed)
        means: list[float] = []
        medians: list[float] = []
        for _ in range(4000):
            sample = [values[rng.randrange(len(values))] for _ in values]
            means.append(statistics.fmean(sample))
            medians.append(statistics.median(sample))
        means.sort()
        medians.sort()
        mean_ci = [means[int(0.025 * (len(means) - 1))], means[int(0.975 * (len(means) - 1))]]
        median_ci = [medians[int(0.025 * (len(medians) - 1))], medians[int(0.975 * (len(medians) - 1))]]
    return {"n": len(values), "mean": mean, "median": statistics.median(values),
            "sample_sd": sd, "min": min(values), "max": max(values),
            "mean_ci95": mean_ci, "median_ci95": median_ci}


def _identity_readiness(experiment: dict[str, Any], runs: list[dict[str, Any]]) -> list[str]:
    protocol = experiment["protocol"]
    issues: list[str] = []
    usable = [r for r in runs if r["status"] == "completed"]
    for run in usable:
        for field in protocol["controlled_fields"]:
            value = _field({"identity": run["identity"], "budget": run["budget"]}, field)
            if value is None or value == "":
                issues.append(f"{run['run_id']}: controlled identity '{field}' is unknown")
        requested_mutations = run["budget"].get("mutation_count")
        actual_mutations = run["budget"].get("actual_mutation_count")
        if requested_mutations is not None and actual_mutations is not None and requested_mutations != actual_mutations:
            issues.append(f"{run['run_id']}: actual mutation count differs from the planned budget")
        post_identity = run.get("post_identity")
        if isinstance(post_identity, dict):
            for field in protocol["controlled_fields"]:
                if not field.startswith("identity."):
                    continue
                name = field.removeprefix("identity.")
                before, after = run["identity"].get(name), post_identity.get(name)
                if after is None or after == "":
                    issues.append(f"{run['run_id']}: post-run identity '{name}' is unknown")
                elif before != after:
                    issues.append(f"{run['run_id']}: identity '{name}' changed during the run")
    if protocol["design"] == "independent" and len(usable) > 1:
        for field in protocol["controlled_fields"]:
            values = [_field({"identity": r["identity"], "budget": r["budget"]}, field) for r in usable]
            known = [v for v in values if v is not None and v != ""]
            if len(known) > 1 and any(v != known[0] for v in known[1:]):
                issues.append(f"controlled identity '{field}' differs across independent runs")
    if protocol["design"] == "paired":
        pairs: dict[str, list[dict[str, Any]]] = {}
        for run in usable:
            pairs.setdefault(run["pair_id"], []).append(run)
        for pair_id, pair_runs in pairs.items():
            if len(pair_runs) != 2 or {r["arm"] for r in pair_runs} != {protocol["arms"]["control"], protocol["arms"]["treatment"]}:
                issues.append(f"pair {pair_id}: requires exactly one completed run per declared arm")
                continue
            for field in protocol["controlled_fields"]:
                a, b = (_field({"identity": r["identity"], "budget": r["budget"]}, field) for r in pair_runs)
                if a is None or b is None or a == "" or b == "":
                    issues.append(f"pair {pair_id}: controlled identity '{field}' is unknown")
                elif a != b:
                    issues.append(f"pair {pair_id}: controlled identity '{field}' differs")
    if not any(
        r["status"] == "completed" and _is_number(r.get("metrics", {}).get(protocol["primary_metric"]["name"]))
        for r in runs
    ):
        issues.append("no completed runs have a valid primary metric")
    # Artifacts are required for a replayable result, but missing hashes do not
    # prevent descriptive reporting.
    for run in usable:
        if not run.get("artifact_sha256"):
            issues.append(f"{run['run_id']}: no artifact hashes recorded")
    return sorted(set(issues))


def _treatment_delivery(experiment: dict[str, Any]) -> dict[str, Any]:
    """Check that the declared treatment actually reached its consumer."""
    gate = experiment["protocol"].get("treatment_delivery_gate")
    if gate is None:
        return {"status": "not_required", "eligible": True, "metrics": {}}
    arm = gate["arm"]
    arm_runs = [run for run in experiment["runs"] if run["arm"] == arm]
    completed = [run for run in arm_runs if run["status"] == "completed"]
    metrics: dict[str, Any] = {}
    states: list[str] = []
    for name, minimum in gate["required_metrics"].items():
        values = [run.get("metrics", {}).get(name) for run in completed]
        known = [value for value in values if _is_number(value)]
        below_minimum = sum(float(value) < minimum for value in known)
        missing = len(values) - len(known)
        if below_minimum:
            status = "not_delivered"
        elif not completed or missing:
            status = "unknown"
        elif len(completed) < len(arm_runs) or len(completed) < experiment["protocol"]["planned_repeats_per_arm"]:
            status = "incomplete"
        else:
            status = "delivered"
        states.append(status)
        metrics[name] = {
            "minimum_per_run": minimum,
            "planned_run_count": len(arm_runs),
            "completed_run_count": len(completed),
            "known_run_count": len(known),
            "satisfied_run_count": sum(float(value) >= minimum for value in known),
            "status": status,
        }
    overall = (
        "not_delivered" if "not_delivered" in states else
        "unknown" if "unknown" in states else
        "incomplete" if "incomplete" in states else
        "delivered"
    )
    return {
        "status": overall,
        "eligible": overall == "delivered",
        "arm": arm,
        "metrics": metrics,
    }


def build_experiment_report(data: Any) -> dict[str, Any]:
    """Validate an experiment protocol and create a reproducible summary."""
    experiment = validate_experiment(data)
    protocol = experiment["protocol"]
    metric_name = protocol["primary_metric"]["name"]
    control, treatment = protocol["arms"]["control"], protocol["arms"]["treatment"]
    runs = experiment["runs"]
    summaries: dict[str, Any] = {}
    values_by_arm: dict[str, list[float]] = {control: [], treatment: []}
    failure_by_arm: dict[str, list[bool]] = {control: [], treatment: []}
    raw_by_arm: dict[str, list[dict[str, Any]]] = {control: [], treatment: []}
    for arm in (control, treatment):
        arm_runs = [r for r in runs if r["arm"] == arm]
        for run in arm_runs:
            value = run.get("metrics", {}).get(metric_name)
            valid = run["status"] == "completed" and _is_number(value)
            failure_by_arm[arm].append(not valid)
            if valid:
                values_by_arm[arm].append(float(value))
            raw_by_arm[arm].append({
                "run_id": run["run_id"], "case_id": run["case_id"],
                "pair_id": run.get("pair_id"), "status": run["status"],
                "value": float(value) if valid else None,
                "missing_metric": run["status"] == "completed" and not _is_number(value),
                "failure_class": run.get("failure_class"),
            })
        summaries[arm] = {
            "planned_or_recorded_runs": len(arm_runs),
            "completed_with_metric": len(values_by_arm[arm]),
            "failed_or_skipped_or_missing_metric": sum(failure_by_arm[arm]),
            "failure_or_missing_rate": (sum(failure_by_arm[arm]) / len(arm_runs)) if arm_runs else None,
            "primary_metric": _describe(values_by_arm[arm], seed_material=f"{experiment['experiment_id']}:{arm}:{metric_name}"),
            "runs": raw_by_arm[arm],
        }

    identity_issues = _identity_readiness(experiment, runs)
    treatment_delivery = _treatment_delivery(experiment)
    if protocol["design"] == "independent":
        stats = compare_arms(
            values_by_arm[control], values_by_arm[treatment],
            control_failed=failure_by_arm[control],
            treatment_failed=failure_by_arm[treatment],
        )
        comparison = {
            "design": "independent",
            "n_independent_units_per_arm": {control: len(values_by_arm[control]), treatment: len(values_by_arm[treatment])},
            "a12_treatment_gt_control": stats.a12,
            "mann_whitney_u": stats.mann_whitney_u,
            "p_value_two_sided": stats.p_value_approx,
            "a12_ci95": list(stats.a12_ci) if stats.a12_ci else None,
            "median_difference_treatment_minus_control": (
                stats.median_treatment - stats.median_control
                if stats.median_treatment is not None and stats.median_control is not None else None
            ),
            "direction": stats.direction,
            "significant_at_0_05": stats.significant,
            "inferential_test_computable": stats.computable,
        }
    else:
        arm_by_pair: dict[str, dict[str, dict[str, Any]]] = {}
        for run in runs:
            if run["status"] != "completed":
                continue
            pair = arm_by_pair.setdefault(run["pair_id"], {})
            pair[run["arm"]] = run
        baseline_values: list[float] = []
        treatment_values: list[float] = []
        for pair in arm_by_pair.values():
            if control not in pair or treatment not in pair:
                continue
            cv = pair[control].get("metrics", {}).get(metric_name)
            tv = pair[treatment].get("metrics", {}).get(metric_name)
            if _is_number(cv) and _is_number(tv):
                baseline_values.append(float(cv))
                treatment_values.append(float(tv))
        stats = compare_paired(baseline_values, treatment_values)
        differences = [t - c for c, t in zip(baseline_values, treatment_values)]
        comparison = {
            "design": "paired",
            "matched_pairs_with_metric": len(differences),
            "median_difference_treatment_minus_control": stats.median_difference,
            "difference_summary": _describe(differences, seed_material=f"{experiment['experiment_id']}:paired:{metric_name}"),
            "p_value_two_sided": stats.p_value_approx,
            "direction": stats.direction,
            "significant_at_0_05": stats.significant,
            "inferential_test_computable": stats.computable,
        }
    observed_direction = comparison.get("direction", "unknown")
    if observed_direction in {"treatment_higher", "treatment_lower"}:
        comparison["treatment_better_by_metric_direction"] = (
            observed_direction == "treatment_higher"
            if protocol["primary_metric"]["direction"] == "maximize"
            else observed_direction == "treatment_lower"
        )
    else:
        comparison["treatment_better_by_metric_direction"] = None
    comparison["metric_direction"] = protocol["primary_metric"]["direction"]
    identity_comparable = not identity_issues
    inferential_available = bool(comparison["inferential_test_computable"])
    eligibility_reasons = list(identity_issues)
    if not treatment_delivery["eligible"]:
        eligibility_reasons.append(
            f"treatment delivery gate is {treatment_delivery['status']}"
        )
    if not inferential_available:
        eligibility_reasons.append("inferential comparison is underpowered or unavailable")
    return {
        "schema_version": "vulnagent.experiment-report/1",
        "experiment_id": experiment["experiment_id"],
        "registered_at": experiment["registered_at"],
        "design": protocol["design"],
        "primary_metric": dict(protocol["primary_metric"]),
        "planned_repeats_per_arm": protocol["planned_repeats_per_arm"],
        "protocol_notes": list(experiment.get("protocol_notes", [])),
        "termination": dict(experiment.get("termination", {"status": "incomplete"})),
        "arms": summaries,
        "comparison": comparison,
        "identity_comparable": identity_comparable,
        "causal_comparison_eligible": (
            identity_comparable and inferential_available
            and treatment_delivery["eligible"]
        ),
        "identity_issues": identity_issues,
        "treatment_delivery": treatment_delivery,
        "comparison_eligibility_reasons": eligibility_reasons,
        "declared_variant_fields": list(protocol.get("variant_fields", [])),
        "case_ledger": experiment["case_ledger"],
        "limitations": [
            "Per-episode observations within one campaign are not independent trials; record one final value per independent run.",
            "A statistical difference in the primary metric is not evidence of vulnerability discovery or security impact.",
            "Unknown identity, missing measurements, and failed runs remain visible and are not converted to zero.",
        ],
    }


def render_markdown(report: dict[str, Any]) -> str:
    """Render a compact human-readable view of a machine report."""
    metric = report["primary_metric"]
    lines = [
        f"# Experiment {report['experiment_id']}",
        "",
        f"- Design: `{report['design']}`",
        f"- Primary metric: `{metric['name']}` ({metric.get('unit', 'unit unspecified')}, {metric['direction']})",
        f"- Causal comparison eligible: `{str(report['causal_comparison_eligible']).lower()}`",
        f"- Treatment delivery: `{report['treatment_delivery']['status']}`",
        "",
        "| Arm | Runs | Valid metric | Failed / skipped / missing | Median | Mean | Sample SD | Mean 95% CI |",
        "|---|---:|---:|---:|---:|---:|---:|---|",
    ]
    for arm, summary in report["arms"].items():
        d = summary["primary_metric"]
        ci = d["mean_ci95"]
        ci_text = f"[{ci[0]:.4g}, {ci[1]:.4g}]" if ci else "unknown"
        value = lambda x: "unknown" if x is None else f"{x:.4g}"
        lines.append(
            f"| {arm} | {summary['planned_or_recorded_runs']} | {summary['completed_with_metric']} | "
            f"{summary['failed_or_skipped_or_missing_metric']} | {value(d['median'])} | {value(d['mean'])} | "
            f"{value(d['sample_sd'])} | {ci_text} |"
        )
    lines += ["", "## Comparison", "", "```json", json.dumps(report["comparison"], ensure_ascii=False, indent=2), "```", ""]
    if report["identity_issues"]:
        lines += ["## Identity limitations", ""]
        lines.extend(f"- {issue}" for issue in report["identity_issues"])
        lines.append("")
    if report.get("protocol_notes"):
        lines += ["## Protocol notes", ""]
        lines.extend(f"- {item}" for item in report["protocol_notes"])
        lines.append("")
    lines += ["## Interpretation limits", ""]
    lines.extend(f"- {item}" for item in report["limitations"])
    return "\n".join(lines) + "\n"


def _atomic_write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    temp.write_text(content, encoding="utf-8")
    temp.replace(path)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="versioned experiment protocol JSON")
    parser.add_argument("--json-out", type=Path, required=True)
    parser.add_argument("--markdown-out", type=Path)
    args = parser.parse_args()
    try:
        experiment = json.loads(args.input.read_text(encoding="utf-8"))
        report = build_experiment_report(experiment)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        raise SystemExit(f"Invalid experiment protocol: {exc}") from exc
    _atomic_write(args.json_out, json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    if args.markdown_out:
        _atomic_write(args.markdown_out, render_markdown(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
