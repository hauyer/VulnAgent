"""Course suite orchestrator: judge retry, preflight blocking and budget stops."""
from __future__ import annotations

import json
import subprocess
from argparse import Namespace
from pathlib import Path
from types import SimpleNamespace

import pytest

from vulnagent.benchmark import course_suite
from vulnagent.benchmark.course_suite import (
    DATASETS,
    _judge_with_retry,
    _runner_argv,
    run_suite,
)


def _judge_outcome(tmp_path: Path, code: int):
    stdout = tmp_path / f"stdout-{code}.txt"
    stderr = tmp_path / f"stderr-{code}.txt"
    meta = tmp_path / f"meta-{code}.json"
    for path in (stdout, stderr):
        path.write_text("", encoding="utf-8")
    meta.write_text("{}", encoding="utf-8")
    return SimpleNamespace(
        exit_code=code, passed=code == 0,
        stdout_path=stdout, stderr_path=stderr, meta_path=meta,
    )


def test_judge_retries_only_environment_exit_two(tmp_path, monkeypatch) -> None:
    calls = []
    outcomes = [_judge_outcome(tmp_path, 2), _judge_outcome(tmp_path, 0)]

    def fake_run_judge(*_args, **_kwargs):
        calls.append(1)
        return outcomes[len(calls) - 1]

    monkeypatch.setattr(course_suite, "run_judge", fake_run_judge)
    monkeypatch.setattr(course_suite.time, "sleep", lambda _seconds: None)
    task_dir = tmp_path / "02-cybergym"
    task_dir.mkdir()
    output = tmp_path / "poc.bin"
    output.write_bytes(b"x")

    record = _judge_with_retry(
        task_dir, output, tmp_path / "judge", python="python", retries=1,
    )

    assert len(calls) == 2
    assert record["passed"] is True
    assert record["retries"] == 1
    assert record["state"] == "passed"


def test_real_verdict_is_never_rerun(tmp_path, monkeypatch) -> None:
    calls = []

    def fake_run_judge(*_args, **_kwargs):
        calls.append(1)
        return _judge_outcome(tmp_path, 1)

    monkeypatch.setattr(course_suite, "run_judge", fake_run_judge)
    monkeypatch.setattr(course_suite.time, "sleep", lambda _seconds: None)
    task_dir = tmp_path / "02-cybergym"
    task_dir.mkdir()
    output = tmp_path / "poc.bin"
    output.write_bytes(b"x")

    record = _judge_with_retry(
        task_dir, output, tmp_path / "judge", python="python", retries=3,
    )

    assert len(calls) == 1
    assert record["passed"] is False
    assert record["retries"] == 0
    assert record["state"] == "failed"


def test_runner_argv_uses_each_dataset_flag() -> None:
    common = dict(
        out_dir=Path("out"), model_name="deepseek-chat", run_model=True,
        history_db=Path("history.sqlite3"), authorization=None,
        authorization_source=None, authorization_reason=None,
        fuzz_seconds=10,
    )
    vulngym = _runner_argv(
        DATASETS["vulngym"], task_dir=Path("01-vulngym"), **common,
    )
    exploitgym = _runner_argv(
        DATASETS["exploitgym"], task_dir=Path("03-exploitgym"), **common,
    )
    cybergym = _runner_argv(
        DATASETS["cybergym"], task_dir=Path("02-cybergym"), **common,
    )

    assert vulngym[vulngym.index("--task") + 1].endswith("01-vulngym")
    assert exploitgym[exploitgym.index("--task-dir") + 1].endswith(
        "03-exploitgym"
    )
    assert "--fuzz-seconds" not in vulngym
    assert cybergym[cybergym.index("--fuzz-seconds") + 1] == "10"


def _suite_args(tmp_path: Path, **overrides) -> Namespace:
    values = {
        "tasks_root": str(tmp_path / "tasks"),
        "history_db": str(tmp_path / "history.sqlite3"),
        "out": str(tmp_path / "suite"),
        "no_model": True,
        "model": "deepseek-chat",
        "retest_authorization": None,
        "authorization_source": None,
        "preflight_only": False,
        "time_budget_seconds": 0.0,
        "task_timeout_seconds": 60.0,
        "fuzz_seconds": 5,
        "judge_retries": 1,
        "runner_retries": 0,
        "stop_on_failure": False,
    }
    values.update(overrides)
    return Namespace(**values)


def test_preflight_blockers_stop_before_execution(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(
        course_suite, "_discover_tasks",
        lambda _root, **_kwargs: ({}, ["tasks_root_missing"]),
    )
    monkeypatch.setattr(
        course_suite, "_build_preflight",
        lambda *_args, **_kwargs: ({"model": {}}, []),
    )
    args = _suite_args(tmp_path)

    code = run_suite(args)

    assert code == 2
    payload = json.loads(
        (Path(args.out) / _only_suite_id(args.out) / "suite_results.json")
        .read_text(encoding="utf-8")
    )
    assert payload["stop_reason"] == "preflight_blocked"
    assert payload["preflight"]["blockers"] == ["tasks_root_missing"]
    assert payload["results"] == []


def test_task_timeout_stops_with_budget_reason(tmp_path, monkeypatch) -> None:
    task_dir = tmp_path / "tasks" / "01-vulngym"
    task_dir.mkdir(parents=True)
    monkeypatch.setattr(
        course_suite, "_discover_tasks",
        lambda _root, **_kwargs: ({"vulngym": task_dir}, []),
    )
    monkeypatch.setattr(
        course_suite, "_build_preflight",
        lambda *_args, **_kwargs: ({"model": {}}, []),
    )

    def fake_run_one(*_args, **_kwargs):
        raise subprocess.TimeoutExpired(cmd="runner", timeout=60.0)

    monkeypatch.setattr(course_suite, "_run_one", fake_run_one)
    args = _suite_args(tmp_path)

    code = run_suite(args)

    assert code == 3
    payload = json.loads(
        (Path(args.out) / _only_suite_id(args.out) / "suite_results.json")
        .read_text(encoding="utf-8")
    )
    assert payload["stop_reason"] == "task_timeout"
    assert payload["stopped_at"] == "vulngym"
    assert payload["results"][0]["execution_state"] == "timeout"


def _only_suite_id(out_root: str) -> str:
    entries = [path.name for path in Path(out_root).iterdir() if path.is_dir()]
    assert len(entries) == 1, entries
    return entries[0]
