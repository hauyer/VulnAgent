"""A crashed VulnGym batch must not leave ``run_state.json`` saying ``running``.

Regression for the batch runner: the state file was written once as
``running`` and only replaced on success, so a failure (or cancellation) left
the output directory permanently occupied and the next run refused to reuse it.
"""

from __future__ import annotations

import json
from pathlib import Path

from vulnagent.benchmark.course_vulngym_batch import CourseVulnGymBatchRunner


def _runner(tmp_path: Path):
    runner = object.__new__(CourseVulnGymBatchRunner)
    runner.out_dir = tmp_path
    return runner


def _write_state(tmp_path: Path, status: str) -> Path:
    path = tmp_path / "run_state.json"
    path.write_text(json.dumps({
        "schema_version": 1,
        "run_id": "20261209T120000-deadbeef",
        "status": status,
        "started_at": "2026-12-09T12:00:00",
        "manifest_sha256": None,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return path


def test_failure_marks_a_running_state_as_terminal(tmp_path):
    path = _write_state(tmp_path, "running")
    runner = _runner(tmp_path)

    runner._mark_run_failed(RuntimeError("boom"))

    state = json.loads(path.read_text(encoding="utf-8"))
    assert state["status"] == "failed"
    assert state["error_type"] == "RuntimeError"
    assert state["failed_at"]
    # Identity fields survive the transition.
    assert state["run_id"] == "20261209T120000-deadbeef"
    assert state["started_at"] == "2026-12-09T12:00:00"
    # Exception text is not persisted (adapters can echo request details).
    assert "boom" not in path.read_text(encoding="utf-8")


def test_failure_keeps_the_error_type_for_cancellation(tmp_path):
    path = _write_state(tmp_path, "running")
    runner = _runner(tmp_path)

    runner._mark_run_failed(KeyboardInterrupt())

    state = json.loads(path.read_text(encoding="utf-8"))
    assert state["status"] == "failed"
    assert state["error_type"] == "KeyboardInterrupt"


def test_failure_never_rewrites_a_completed_state(tmp_path):
    path = _write_state(tmp_path, "completed")
    before = path.read_text(encoding="utf-8")
    runner = _runner(tmp_path)

    runner._mark_run_failed(RuntimeError("late"))

    assert path.read_text(encoding="utf-8") == before


def test_failure_without_a_state_file_is_a_noop(tmp_path):
    runner = _runner(tmp_path)
    runner._mark_run_failed(RuntimeError("before reservation"))
    assert not (tmp_path / "run_state.json").exists()


def test_failure_on_unreadable_state_does_not_raise(tmp_path):
    path = tmp_path / "run_state.json"
    path.write_text("{not json", encoding="utf-8")
    runner = _runner(tmp_path)

    runner._mark_run_failed(RuntimeError("x"))  # must not raise

    assert path.read_text(encoding="utf-8") == "{not json"