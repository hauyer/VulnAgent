"""Tests for the Stage 5 ablation summarizer.

The fixture mirrors the real campaign ``manifest.json``: ``n_seeds`` sits at the
top level, crash facts live in ``acceptance`` / ``poc_sha256`` / ``judge_passed``
and the per-round ``artifacts`` counter, and the fuzz time lives in
``budget_ledger.actual_fuzz_seconds``. The earlier summarizer read none of these,
so every crash count was 0 and every seed count was None.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "experiments"))

from summarize_stage5_ablation import aggregate, collect, render  # noqa: E402


def _write_manifest(
    root: Path, target: str, arm: str, run: int, *,
    acceptance: str,
    judge_passed: bool,
    poc_sha256: str,
    n_seeds: int,
    cov_init: int,
    cov_final: int,
    exec_per_sec: int,
    actual_fuzz_seconds: float,
    artifacts: int = 0,
    seconds: float = 183.0,
) -> None:
    run_dir = root / target / arm / f"run{run}" / target
    run_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        "run_id": f"20261210T00000{run}-fixture",
        "task": target,
        "acceptance": acceptance,
        "judge_passed": judge_passed,
        "poc_sha256": poc_sha256,
        "n_seeds": n_seeds,
        "budget_ledger": {"actual_fuzz_seconds": actual_fuzz_seconds},
        "fuzz_stats": {
            "cov_init": cov_init,
            "cov_final": cov_final,
            "ft_final": 0,
            "exec_per_sec": exec_per_sec,
            "seconds": seconds,
            "fuzz_seconds_actual": actual_fuzz_seconds,
            "round_count": 3,
            "non_target_restarts": 0,
            "rounds": [
                {"round": 1, "budget_seconds": actual_fuzz_seconds,
                 "elapsed_seconds": seconds, "rc": 0,
                 "exec_per_sec": exec_per_sec, "cov_init": cov_init,
                 "cov_final": cov_final, "n_runs": 1000,
                 "artifacts": artifacts, "non_target_artifacts": 0,
                 "log": "fuzz.log"},
            ],
        },
    }
    (run_dir / "manifest.json").write_text(
        json.dumps(payload), encoding="utf-8")


def test_real_manifest_schema_is_read_not_zeroed(tmp_path):
    _write_manifest(
        tmp_path, "arvo-395207094", "all_on", 1,
        acceptance="passed", judge_passed=True, poc_sha256="a" * 64,
        n_seeds=105, cov_init=912, cov_final=1148, exec_per_sec=344,
        actual_fuzz_seconds=91.5, artifacts=2)

    rows = collect(tmp_path)
    assert len(rows) == 1
    row = rows[0]
    assert row["n_seeds"] == 105                 # top-level, not seed_stage
    assert row["acceptance"] == "passed"
    assert row["poc_found"] is True
    assert row["judge_passed"] is True
    assert row["artifacts"] == 2                 # sum of rounds[].artifacts
    assert row["actual_fuzz_seconds"] == pytest.approx(91.5)
    assert row["ttfc_seconds"] == pytest.approx(91.5)
    assert row["arm_base"] == "all_on"
    assert row["run_name"] == "run1"


def test_two_pass_drop_is_significant_and_crash_free_arm_has_no_ttfc(tmp_path):
    for run in (1, 2, 3):
        _write_manifest(
            tmp_path, "arvo-395207094", "all_on", run,
            acceptance="passed", judge_passed=True, poc_sha256="b" * 64,
            n_seeds=105, cov_init=912, cov_final=1148, exec_per_sec=340,
            actual_fuzz_seconds=92.0, artifacts=1)
        _write_manifest(
            tmp_path, "arvo-395207094", "no_archive_seeds", run,
            acceptance="no_crash", judge_passed=False, poc_sha256="",
            n_seeds=12, cov_init=812, cov_final=1120, exec_per_sec=389,
            actual_fuzz_seconds=180.0, artifacts=0)

    summary = aggregate(collect(tmp_path))
    by_arm = {g["arm_base"]: g for g in summary}

    assert by_arm["all_on"]["attribution"] == "baseline"
    assert by_arm["all_on"]["judge_passed_count"] == 3
    ablated = by_arm["no_archive_seeds"]
    assert ablated["judge_passed_count"] == 0
    assert ablated["attribution"] == "significant_positive_contribution"
    # The ablated arm never crashed: no TTFC may be invented from the budget.
    assert ablated["ttfc_mean"] is None
    assert all(row["ttfc_seconds"] is None for row in collect(tmp_path)
               if row["arm_base"] == "no_archive_seeds")


def test_coverage_collapse_is_not_labelled_no_observable_effect(tmp_path):
    """``1112 → 0`` with 1/3 → 0/3 passes is a collapse, not a no-op.

    The old rule only compared coverage when the pass counts were equal, so the
    wavpack ``no_archive_seeds`` arm (100% coverage loss, the fuzzer never even
    initialised) was reported as ``no_observable_effect_in_budget``.
    """
    covs = (1112, 1090, 1135)
    for run in (1, 2, 3):
        _write_manifest(
            tmp_path, "arvo-395207094", "all_on", run,
            acceptance="passed" if run == 3 else "judge_rejected",
            judge_passed=run == 3, poc_sha256="e" * 64,
            n_seeds=6, cov_init=1024, cov_final=covs[run - 1],
            exec_per_sec=34, actual_fuzz_seconds=8.3 + run, artifacts=1)
        _write_manifest(
            tmp_path, "arvo-395207094", "no_archive_seeds", run,
            acceptance="no_crash", judge_passed=False, poc_sha256="",
            n_seeds=62, cov_init=0, cov_final=0,
            exec_per_sec=227722, actual_fuzz_seconds=180.0, artifacts=0)

    summary = aggregate(collect(tmp_path))
    by_arm = {g["arm_base"]: g for g in summary}
    assert by_arm["all_on"]["attribution"] == "baseline"
    assert by_arm["all_on"]["judge_passed_count"] == 1
    collapsed = by_arm["no_archive_seeds"]
    assert collapsed["judge_passed_count"] == 0
    assert collapsed["attribution"] == "severe_coverage_collapse"

    text = render(collect(tmp_path), summary, tmp_path)
    assert "severe_coverage_collapse" in text
    assert "no_observable_effect_in_budget" not in text.split(
        "Reading rules")[0].split("arvo-395207094")[1]


def test_same_pass_count_without_coverage_delta_is_no_observable_effect(tmp_path):
    for run in (1, 2, 3):
        _write_manifest(
            tmp_path, "arvo-18140", "all_on", run,
            acceptance="passed", judge_passed=True, poc_sha256="c" * 64,
            n_seeds=105, cov_init=500, cov_final=900, exec_per_sec=1000,
            actual_fuzz_seconds=40.0, artifacts=1)
        _write_manifest(
            tmp_path, "arvo-18140", "no_dict", run,
            acceptance="passed", judge_passed=True, poc_sha256="d" * 64,
            n_seeds=105, cov_init=500, cov_final=902, exec_per_sec=1010,
            actual_fuzz_seconds=41.0, artifacts=1)

    summary = aggregate(collect(tmp_path))
    by_arm = {g["arm_base"]: g for g in summary}
    assert by_arm["no_dict"]["attribution"] == "no_observable_effect_in_budget"
    assert by_arm["no_dict"]["judge_passed_count"] == 3

    text = render(collect(tmp_path), summary, tmp_path)
    assert "Grouped summary" in text
    assert "Per-run audit trail" in text
    assert "n=3" in text
    assert "180" not in text.split("Reading rules")[0]  # budget is 40/41 s here