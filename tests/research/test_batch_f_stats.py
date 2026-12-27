"""Batch F statistics-correction tests (course_high_score_guide.md §7).

Covers:
* standard median for even-length arms (mean of the two middle values, not
  the old upper-middle value);
* recomputed cjson v2 medians read from the real paired artifact
  (6769.0 baseline / 6591.5 evolved, not the old 6796 / 6603);
* backfilled-trace flagging (run_id containing "backfill" must be marked
  is_backfill=true with an explicit warning note, never as live autonomy);
* ft / cov / llvm-cov reported as three strictly separate columns.

No Docker, no fuzz, no LLM. The v2 paired artifact is read from disk only;
if it is absent the two recompute tests skip rather than fail.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "experiments" / "research"))
sys.path.insert(0, str(REPO_ROOT / "src"))

import fuzz_stats  # noqa: E402
from experiment_report import coverage_columns  # noqa: E402

V2_PAIRED = (REPO_ROOT / "artifacts" / "seedloop_evolve_2026-10-15"
             / "v2_routesAB" / "paired_comparison.json")


def test_median_even_length():
    # Even length: mean of the two middle values, NOT the upper middle value.
    assert fuzz_stats.median_sorted([1, 2, 3, 4]) == 2.5
    assert fuzz_stats.median([4, 3, 2, 1]) == 2.5
    # Guard against the pre-Fix upper-median bug: it would have returned 3.
    assert fuzz_stats.median_sorted([1, 2, 3, 4]) != 3


def test_median_odd_length():
    assert fuzz_stats.median([1, 2, 3]) == 2.0
    assert fuzz_stats.median_sorted([1, 2, 3]) == 2.0


def _load_v2_paired() -> dict:
    import pytest

    if not V2_PAIRED.exists():
        pytest.skip("v2 paired_comparison.json not present in this checkout")
    return json.loads(V2_PAIRED.read_text(encoding="utf-8"))


def test_median_cjson_v2_recomputed():
    data = _load_v2_paired()
    # Standard median of the baseline arm: (6742+6796)/2 = 6769.0.
    # The old upper-median run had recorded 6796 in paired_stats.
    assert fuzz_stats.median(data["baseline_fts"]) == 6769.0


def test_median_cjson_v2_llm_recomputed():
    data = _load_v2_paired()
    # Standard median of the LLM/evolved arm: (6580+6603)/2 = 6591.5.
    # The old upper-median run had recorded 6603 in paired_stats.
    assert fuzz_stats.median(data["evolved_fts"]) == 6591.5


def test_backfill_trace_flagged():
    from seed_loop_evolve import assemble_trace_record, build_trace_from_paired

    paired = {
        "target": "cjson-test",
        "seconds_per_run": 1,
        "baseline_fts": [100, 110],
        "rounds_log": [],
        "evolved_fts": [90, 95],
        "paired_stats": {"a12_b_gt_a": 0.25, "one_sided_p": 0.9},
    }
    trace = build_trace_from_paired(
        paired,
        task_id="seedloop-evolve:cjson-test",
        run_id="backfill-2026-10-15",
    )
    record = assemble_trace_record(trace, is_backfill=True)

    assert record["is_backfill"] is True
    assert "backfill" in record["run_id"]
    assert record["note"] == "backfilled trace, not live autonomous decisions"
    assert record["num_steps"] == len(record["steps"])

    # A live run is explicitly marked non-backfill and carries no warning.
    live = assemble_trace_record(trace, is_backfill=False)
    assert live["is_backfill"] is False
    assert "note" not in live


def test_ft_cov_llvm_cov_separated():
    cols = coverage_columns(ft=7001.0, cov_libfuzzer=42.3, llvm_cov=38.9)
    # Three distinct columns; ft is the LLVM features composite signal and
    # must not be reported as edges / functions / vulns.
    assert cols["ft_features"] == 7001.0
    assert cols["cov_self_reported"] == 42.3
    assert cols["llvm_cov_measured"] == 38.9
    assert cols["ft_features"] != cols["cov_self_reported"]
    assert cols["cov_self_reported"] != cols["llvm_cov_measured"]
    assert "features" in cols["metric_note"]

    # A missing measurement stays None -- never back-filled from another column.
    partial = coverage_columns(ft=1234.0)
    assert partial["ft_features"] == 1234.0
    assert partial["cov_self_reported"] is None
    assert partial["llvm_cov_measured"] is None
