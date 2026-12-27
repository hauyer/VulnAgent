"""Unit tests for the W4/W5 ablation runner (experiments.run_course_ablation).

Covers the pure scoring logic (GT matching, candidate-layer counting) without
re-running the full nltk audit or the runtime graph.
"""

from __future__ import annotations

import json

import pytest

from experiments.run_course_ablation import (
    GT_CRITICAL_LINE,
    GT_ENTRY_FILE,
    GT_ENTRY_LINE,
    hit_gt_candidate,
    load_labels,
    run_verify_ablation,
)


class _Loc(dict):
    pass


def _candidate(vulnerability_id: str, file_path: str, line: int) -> dict:
    return {
        "vulnerability_id": vulnerability_id,
        "location": {"file_path": file_path, "line_start": line},
    }


def test_hit_gt_entry_line_within_tolerance() -> None:
    assert hit_gt_candidate([_candidate("a", GT_ENTRY_FILE, GT_ENTRY_LINE)]) is True


def test_hit_gt_critical_line_within_tolerance() -> None:
    assert hit_gt_candidate([_candidate("b", GT_ENTRY_FILE, GT_CRITICAL_LINE)]) is True


def test_hit_gt_tolerance_misses_far_line() -> None:
    assert hit_gt_candidate([_candidate("c", GT_ENTRY_FILE, GT_ENTRY_LINE + 100)]) is False


def test_hit_gt_ignores_other_files() -> None:
    assert hit_gt_candidate([_candidate("d", "other/app.py", GT_CRITICAL_LINE)]) is False


def test_hit_gt_ignores_missing_location() -> None:
    assert hit_gt_candidate([{"vulnerability_id": "e", "location": None}]) is False


def test_load_labels_has_nine_samples() -> None:
    labels = load_labels()
    assert len(labels) == 9
    assert labels["s01_shutdown_no_auth"]["positive"] is True
    assert labels["s02_auth_guard_before"]["positive"] is False


def test_verify_ablation_candidate_layer_counts(tmp_path) -> None:
    """Frozen same candidates: direct report keeps all, verification keeps one."""
    (tmp_path / "discover").mkdir()
    (tmp_path / "verification").mkdir()
    (tmp_path / "export").mkdir()
    candidates = [
        _candidate("vuln-a", GT_ENTRY_FILE, GT_CRITICAL_LINE),
        _candidate("vuln-b", "other/app.py", 10),
    ]
    (tmp_path / "discover" / "candidates.jsonl").write_text(
        json.dumps(candidates), encoding="utf-8"
    )
    (tmp_path / "verification" / "verification.jsonl").write_text(
        "\n".join(
            [
                json.dumps({"candidate_id": "vuln-a", "status": "confirmed_by_observation"}),
                json.dumps({"candidate_id": "vuln-b", "status": "not_verified"}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / "export" / "findings.jsonl").write_text(
        json.dumps([candidates[0]]), encoding="utf-8"
    )

    rows = run_verify_ablation(tmp_path)
    by_method = {row["method"]: row for row in rows}
    assert by_method["direct_report"]["true_positive_candidates"] == 1
    assert by_method["direct_report"]["false_positive_candidates"] == 1
    assert by_method["independent_verification"]["true_positive_candidates"] == 1
    assert by_method["independent_verification"]["false_positive_candidates"] == 0
    assert by_method["independent_verification"]["rejected_findings"] == 1
