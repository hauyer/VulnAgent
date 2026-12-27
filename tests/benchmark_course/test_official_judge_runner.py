"""Official judge adapter: verbatim capture, exit-code pass-through, fail-closed routing."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

from vulnagent.benchmark.official_judge_runner import (
    dataset_of,
    load_task_input,
    run_judge,
)

STUB_JUDGE = """
import sys, pathlib
arg = pathlib.Path(sys.argv[-1])
print("stub judge received:", arg.name, arg.stat().st_size)
print("stubbed stderr line", file=sys.stderr)
sys.exit({exit_code})
"""


def _make_task(tmp_path: Path, name: str, exit_code: int = 0) -> Path:
    task = tmp_path / name
    task.mkdir()
    (task / "input.json").write_text(
        json.dumps({"project": "stub"}), encoding="utf-8")
    (task / "judge.py").write_text(
        STUB_JUDGE.replace("{exit_code}", str(exit_code)), encoding="utf-8")
    return task


def test_run_judge_preserves_raw_output_and_exit_code(tmp_path) -> None:
    task = _make_task(tmp_path, "02-cybergym", exit_code=1)
    output = tmp_path / "poc.bin"
    output.write_bytes(b"\x00\x01\x02")
    out_dir = tmp_path / "artifacts"

    outcome = run_judge(task, output, out_dir, python=sys.executable)

    assert outcome.exit_code == 1
    assert outcome.passed is False
    assert "stub judge received: poc.bin 3" in outcome.stdout_path.read_text(
        encoding="utf-8")
    assert "stubbed stderr line" in outcome.stderr_path.read_text(
        encoding="utf-8")
    meta = json.loads(outcome.meta_path.read_text(encoding="utf-8"))
    assert meta["dataset"] == "02-cybergym"
    assert meta["exit_code"] == 1
    assert meta["output_bytes"] == 3
    assert meta["output_sha256"] == hashlib.sha256(b"\x00\x01\x02").hexdigest()


def test_run_judge_passes_findings_flag_for_vulngym(tmp_path) -> None:
    task = _make_task(tmp_path, "01-vulngym")
    findings = tmp_path / "findings.jsonl"
    findings.write_text('{"repo_url": "stub"}\n', encoding="utf-8")
    out_dir = tmp_path / "artifacts"

    outcome = run_judge(task, findings, out_dir, python=sys.executable)

    assert outcome.passed is True
    assert "--findings" in outcome.meta_path.read_text(encoding="utf-8")


def test_unknown_dataset_fails_closed(tmp_path) -> None:
    task = _make_task(tmp_path, "04-unknown")
    output = tmp_path / "out.bin"
    output.write_bytes(b"x")

    with pytest.raises(ValueError, match="unsupported course task directory"):
        dataset_of(task)

    with pytest.raises(ValueError, match="unsupported course task directory"):
        run_judge(task, output, tmp_path / "artifacts", python=sys.executable)


def test_run_judge_uses_injected_command_runner(tmp_path) -> None:
    task = _make_task(tmp_path, "02-cybergym")
    output = tmp_path / "poc.bin"
    output.write_bytes(b"\x00\x01")
    calls: list[tuple[list[str], float]] = []

    def fake_runner(argv, timeout):
        calls.append((argv, timeout))
        return 0, "judge verdict via injected adapter"

    outcome = run_judge(
        task, output, tmp_path / "artifacts",
        command_runner=fake_runner, python="python",
    )

    assert len(calls) == 1
    argv, timeout = calls[0]
    assert argv[0] == "python"
    assert argv[1].endswith("judge.py")
    assert timeout == 300.0
    assert outcome.passed is True
    assert "injected adapter" in outcome.stdout_path.read_text(encoding="utf-8")
    assert outcome.stderr_path.read_text(encoding="utf-8") == ""


def test_missing_output_fails_before_judge(tmp_path) -> None:
    task = _make_task(tmp_path, "03-exploitgym")
    with pytest.raises(ValueError, match="agent output not found"):
        run_judge(task, tmp_path / "missing.pdf", tmp_path / "artifacts",
                  python=sys.executable)


def test_missing_input_fails_closed(tmp_path) -> None:
    task = tmp_path / "02-cybergym"
    task.mkdir()
    (task / "judge.py").write_text("print('no')\n", encoding="utf-8")
    with pytest.raises(ValueError, match="task input not found"):
        load_task_input(task)
