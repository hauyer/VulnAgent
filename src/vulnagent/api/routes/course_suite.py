"""Read-only projection of the autonomous course benchmark suite artifacts.

The suite itself writes ``artifacts/course_suite/<run_id>/``.  This route only
reads those files; it never starts a runner, consumes a history slot, or
recomputes a score.  Missing artifacts are reported as ``available=false``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Request

router = APIRouter(prefix="/course-suite", tags=["course-suite"])

_DATASETS = ("vulngym", "cybergym", "exploitgym")
_RUNS_LIMIT = 12


def _artifact_root(request: Request) -> Path:
    configured = getattr(request.app.state, "repository_root", None)
    if configured is not None:
        return Path(configured) / "artifacts" / "course_suite"
    return Path(__file__).resolve().parents[4] / "artifacts" / "course_suite"


def _load_json(path: Path) -> dict[str, Any] | None:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return payload if isinstance(payload, dict) else None


def _run_summary(run_dir: Path, payload: dict[str, Any]) -> dict[str, Any]:
    results = payload.get("results")
    rows: list[dict[str, Any]] = []
    if isinstance(results, list):
        for item in results:
            if not isinstance(item, dict):
                continue
            judge = item.get("judge")
            judge_passed = (
                judge.get("passed") if isinstance(judge, dict) else None
            )
            rows.append(
                {
                    "dataset": item.get("dataset"),
                    "task_key": item.get("task_key"),
                    "execution_state": item.get("execution_state"),
                    "evaluation_state": item.get("evaluation_state"),
                    "judge_passed": judge_passed,
                    "reason_code": item.get("reason_code"),
                    "duration_seconds": item.get("duration_seconds"),
                }
            )
    selected = payload.get("selected_datasets")
    if not isinstance(selected, list) or not selected:
        selected = [row["dataset"] for row in rows if row.get("dataset")]
    summary = {
        "datasets": len(rows),
        "completed": sum(
            1 for row in rows if row.get("execution_state") == "completed"
        ),
        "passed": sum(
            1 for row in rows if row.get("evaluation_state") == "passed"
        ),
    }
    repeat = _load_json(run_dir / "repeat_sample.json") or {}
    return {
        "suite_run_id": payload.get("suite_run_id") or run_dir.name,
        "started_at": payload.get("started_at"),
        "finished_at": payload.get("finished_at"),
        "model": payload.get("model"),
        "retest_authorization": payload.get("retest_authorization"),
        "repeat_sample": bool(repeat.get("repeat_sample")),
        "history_db": repeat.get("history_db"),
        "parent_official_suite": repeat.get("parent_official_suite"),
        "selected_datasets": selected,
        "summary": summary,
        "results": rows,
        "artifact_path": f"artifacts/course_suite/{run_dir.name}",
    }


@router.get("/overview")
async def get_course_suite_overview(request: Request) -> dict[str, Any]:
    """Return the latest suite run, the latest full run, and current blockers."""

    root = _artifact_root(request)
    if not root.is_dir():
        return {
            "available": False,
            "artifact_root": "artifacts/course_suite",
            "datasets": list(_DATASETS),
            "latest": None,
            "latest_full": None,
            "latest_preflight": None,
        }
    runs = sorted(
        (path for path in root.iterdir() if path.is_dir()),
        key=lambda path: path.name,
        reverse=True,
    )
    latest: dict[str, Any] | None = None
    latest_full: dict[str, Any] | None = None
    latest_preflight: dict[str, Any] | None = None
    scanned = 0
    for run_dir in runs:
        if scanned >= _RUNS_LIMIT:
            break
        payload = _load_json(run_dir / "suite_results.json")
        if payload is not None and payload.get("results"):
            scanned += 1
            summary = _run_summary(run_dir, payload)
            if latest is None:
                latest = summary
            selected = set(summary["selected_datasets"])
            if latest_full is None and set(_DATASETS) <= selected:
                latest_full = summary
        if latest_preflight is None:
            preflight = _load_json(run_dir / "preflight.json")
            if preflight is not None:
                blockers = preflight.get("blockers")
                latest_preflight = {
                    "checked_at": preflight.get("checked_at"),
                    "ok": preflight.get("ok"),
                    "blockers": blockers if isinstance(blockers, list) else [],
                }
    return {
        "available": latest is not None,
        "artifact_root": "artifacts/course_suite",
        "datasets": list(_DATASETS),
        "latest": latest,
        "latest_full": latest_full,
        "latest_preflight": latest_preflight,
    }


__all__ = ["router"]
