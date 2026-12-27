from __future__ import annotations

import json
from pathlib import Path

from experiments.audit_arvo_judge_path import audit_root, render_markdown


def _manifest(root: Path, task: str, arm: str, run: str, *,
              acceptance: str, judge_log: str) -> Path:
    task_dir = root / task.replace(":", "-") / arm / run / task.replace(":", "-")
    (task_dir / "container_ws" / "judge").mkdir(parents=True, exist_ok=True)
    (task_dir / "manifest.json").write_text(
        json.dumps({"task": task, "acceptance": acceptance,
                    "judge_passed": False}),
        encoding="utf-8")
    (task_dir / "container_ws" / "judge" / "judge_stdout.txt").write_text(
        judge_log, encoding="utf-8")
    return task_dir / "manifest.json"


def test_audit_marks_only_empty_judge_path_rejections(tmp_path: Path) -> None:
    root = tmp_path / "matrix"
    _manifest(
        root, "arvo:1", "all_on", "run1",
        acceptance="judge_rejected",
        judge_log="can't find '__main__' module in '...'")
    _manifest(
        root, "arvo:1", "all_on", "run2",
        acceptance="judge_rejected",
        judge_log="vul_exit_code=1 fix_exit_code=0")
    _manifest(
        root, "arvo:2", "no_dict", "run1",
        acceptance="passed",
        judge_log="vul_exit_code=1 fix_exit_code=0")

    report = audit_root(root)

    assert report["manifests"] == 3
    assert report["judge_path_invalid"] == 1
    assert report["by_task"]["arvo:1"]["judge_path_invalid"] == 1
    invalid = [r for r in report["runs"] if r["judge_path_invalid"]]
    assert invalid[0]["corrected_acceptance"] == "judge_unavailable"
    assert invalid[0]["arm"] == "all_on"
    markdown = render_markdown(report)
    assert "judge_unavailable" in markdown
    assert "arvo:1" in markdown
