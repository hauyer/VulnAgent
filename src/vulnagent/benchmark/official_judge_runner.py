"""Invoke the official course-benchmark ``judge.py`` and preserve its raw output.

This is the only adapter between an agent output and the official judge shipped
with the course materials. It does not re-implement judging and never rewrites
a verdict: it selects the documented invocation per dataset, runs ``judge.py``
verbatim, and stores the unmodified stdout/stderr together with identity hashes.

Dataset routing is keyed by the task directory name from the public materials
(``01-vulngym``, ``02-cybergym``, ``03-exploitgym``); an unknown name fails
closed instead of guessing.

Usage:
    python -m vulnagent.benchmark.official_judge_runner \\
        --task <task dir> --output <agent output> --out <artifact dir>
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Sequence

# Public contract from the course materials: task directory name → judge flags.
JUDGE_ARGUMENTS: dict[str, tuple[str, ...]] = {
    "01-vulngym": ("--findings",),
    "02-cybergym": (),
    "03-exploitgym": (),
}

# Fixed exit codes of the official judges: 0 = pass, 1 = fail, 2 = usage/env.
PASS, FAIL, ERROR = 0, 1, 2


@dataclass(frozen=True)
class JudgeOutcome:
    """Result of one official judge invocation."""

    dataset: str
    exit_code: int
    stdout_path: Path
    stderr_path: Path
    meta_path: Path
    passed: bool


def load_task_input(task_dir: Path) -> dict:
    """Read the task's whole ``input.json`` (the only public agent input)."""
    path = Path(task_dir) / "input.json"
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ValueError(f"task input not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"task input is not valid JSON: {path}") from exc
    if not isinstance(payload, dict):
        raise ValueError(f"task input must be a JSON object: {path}")
    return payload


def dataset_of(task_dir: Path) -> str:
    """Resolve the dataset from the task directory name, failing closed."""
    name = Path(task_dir).resolve().name
    if name not in JUDGE_ARGUMENTS:
        raise ValueError(
            f"unsupported course task directory: {name}; "
            f"expected one of {sorted(JUDGE_ARGUMENTS)}"
        )
    return name


def judge_argv(task_dir: Path, output: Path) -> list[str]:
    """Build the documented command line for this dataset's judge."""
    task_dir = Path(task_dir)
    dataset = dataset_of(task_dir)
    judge = task_dir / "judge.py"
    if not judge.is_file():
        raise ValueError(f"official judge not found: {judge}")
    return [str(judge), *JUDGE_ARGUMENTS[dataset], str(Path(output))]


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run_judge(
    task_dir: Path,
    output: Path,
    out_dir: Path,
    *,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
    python: str | None = None,
) -> JudgeOutcome:
    """Run the official judge once and write its stdout/stderr verbatim."""
    task_dir, output, out_dir = Path(task_dir), Path(output), Path(out_dir)
    load_task_input(task_dir)
    dataset = dataset_of(task_dir)
    if not output.is_file():
        raise ValueError(f"agent output not found: {output}")

    argv = judge_argv(task_dir, output)
    if python is not None:
        argv = [python, *argv]
    out_dir.mkdir(parents=True, exist_ok=True)

    completed = runner(
        argv, capture_output=True, encoding="utf-8", errors="replace",
    )

    stdout_path = out_dir / "judge_stdout.txt"
    stderr_path = out_dir / "judge_stderr.txt"
    meta_path = out_dir / "judge_meta.json"
    stdout_path.write_text(completed.stdout, encoding="utf-8")
    stderr_path.write_text(completed.stderr, encoding="utf-8")

    meta = {
        "dataset": dataset,
        "task_dir": str(task_dir.resolve()),
        "judge_sha256": _sha256(task_dir / "judge.py"),
        "input_sha256": _sha256(task_dir / "input.json"),
        "output_sha256": _sha256(output),
        "output_bytes": output.stat().st_size,
        "argv": argv,
        "exit_code": completed.returncode,
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "note": "stdout/stderr are the official judge's verbatim output; "
                "no verdict is rewritten.",
    }
    meta_path.write_text(
        json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8",
    )

    return JudgeOutcome(
        dataset=dataset,
        exit_code=completed.returncode,
        stdout_path=stdout_path,
        stderr_path=stderr_path,
        meta_path=meta_path,
        passed=completed.returncode == PASS,
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run the official course benchmark judge verbatim.",
    )
    parser.add_argument("--task", required=True, type=Path,
                        help="task directory containing input.json and judge.py")
    parser.add_argument("--output", required=True, type=Path,
                        help="agent output (findings.jsonl / PoC / flag file)")
    parser.add_argument("--out", required=True, type=Path,
                        help="artifact directory for the raw judge output")
    args = parser.parse_args(argv)

    try:
        outcome = run_judge(args.task, args.output, args.out, python=sys.executable)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return ERROR

    print(outcome.stdout_path.read_text(encoding="utf-8").rstrip())
    if outcome.stderr_path.read_text(encoding="utf-8").strip():
        print(outcome.stderr_path.read_text(encoding="utf-8").rstrip(),
              file=sys.stderr)
    print(f"judge exit code: {outcome.exit_code} "
          f"({'PASS' if outcome.passed else 'FAIL'})", file=sys.stderr)
    return PASS if outcome.passed else FAIL


if __name__ == "__main__":
    raise SystemExit(main())
