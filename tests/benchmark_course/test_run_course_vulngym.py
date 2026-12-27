from __future__ import annotations

import json
from argparse import Namespace
from pathlib import Path
from types import SimpleNamespace

from experiments import run_course_vulngym


def test_evaluate_runs_course_judge_in_utf8_mode(
    tmp_path: Path, monkeypatch
) -> None:
    run_dir = tmp_path / "run"
    export_dir = run_dir / "export"
    export_dir.mkdir(parents=True)
    (export_dir / "findings.jsonl").write_text("{}\n", encoding="utf-8")
    judge = tmp_path / "judge.py"
    judge.write_text("# fake judge\n", encoding="utf-8")
    captured: dict[str, object] = {}

    def fake_run(cmd: list[str], **kwargs: object) -> SimpleNamespace:
        captured["cmd"] = cmd
        captured["kwargs"] = kwargs
        return SimpleNamespace(
            returncode=0,
            stdout="dynamic oracle : CONFIRMED\nadvisory recall: 100.00%\n",
            stderr="",
        )

    monkeypatch.setattr(run_course_vulngym.subprocess, "run", fake_run)
    args = Namespace(
        run_dir=run_dir,
        judge=judge,
        no_dynamic=False,
        timeout=30,
    )

    assert run_course_vulngym.cmd_evaluate(args) == 0

    command = captured["cmd"]
    assert command[1:3] == ["-X", "utf8"]
    result = json.loads(
        (run_dir / "evaluate" / "judge_result.json").read_text(encoding="utf-8")
    )
    assert result["python_utf8_mode"] is True
    assert result["dynamic_oracle"] == "CONFIRMED"
    assert result["advisory_recall"] == "100.00%"


def test_verify_uses_default_trigger_when_none(
    tmp_path: Path, monkeypatch
) -> None:
    run_dir = tmp_path / "run"
    discover_dir = run_dir / "discover"
    discover_dir.mkdir(parents=True)
    candidate_id = "vulnerability-test"
    (discover_dir / "candidates.jsonl").write_text(
        json.dumps([{
            "vulnerability_id": candidate_id,
            "location": {"file_path": "nltk/app/wordnet_app.py", "line_start": 1},
            "metadata": {
                "control_conditions": ["SHUTDOWN THE SERVER"],
                "course_entry_point": {"symbol": "do_GET"},
            },
        }]),
        encoding="utf-8",
    )
    captured: dict[str, object] = {}

    class FakeAdapter:
        def __init__(self, **kwargs: object) -> None:
            captured["adapter_kwargs"] = kwargs

        def verify(self, spec: object) -> SimpleNamespace:
            captured["trigger_path"] = spec.candidate_requests[0]["path"]
            return SimpleNamespace(
                as_dict=lambda: {
                    "candidate_id": candidate_id,
                    "status": "confirmed_by_observation",
                }
            )

    monkeypatch.setattr(run_course_vulngym, "CourseVerificationAdapter", FakeAdapter)
    args = Namespace(
        run_dir=run_dir,
        trigger=None,
        port=8000,
        container="course-test-container",
        retries=1,
        no_docker=False,
    )

    assert run_course_vulngym.cmd_verify(args) == 0

    assert captured["trigger_path"] == "SHUTDOWN%20THE%20SERVER"
    outcomes = (run_dir / "verification" / "verification.jsonl").read_text(
        encoding="utf-8"
    )
    assert json.loads(outcomes)["status"] == "confirmed_by_observation"
