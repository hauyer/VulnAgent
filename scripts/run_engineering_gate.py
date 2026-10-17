#!/usr/bin/env python
"""R9.3: run an engineering gate and persist a reproducible gate record.

The course guide requires: every engineering check must save the ACTUAL
command, start/end time, code snapshot, runtime environment, results and skip
reasons.  Example commands written in docs are NOT historical proof -- this
script turns "run the gate" into a persisted record that a second person can
audit from ``artifacts/engineering_gates/<UTC-stamp>/gate_record.json``.

Usage (host, from repo root)::

    .\\.venv\\Scripts\\python.exe scripts\\run_engineering_gate.py

Override the command list::

    .\\.venv\\Scripts\\python.exe scripts\\run_engineering_gate.py \\
        --command "python -m pytest tests/contracts -q" \\
        --command "python -m pytest tests/architecture -q"

Each run writes a NEW timestamped directory (idempotent re-runs are expected
and recorded separately).  Exit code is non-zero iff any command failed.

The embedded SCENARIO_CHECKLIST maps the course guide section-8 acceptance
scenarios to the test modules that cover them; the script verifies the listed
paths exist and records missing coverage honestly instead of failing the gate
on it.
"""

from __future__ import annotations

import argparse
import json
import platform
import re
import subprocess
import sys
from datetime import datetime, timezone
from importlib import metadata as importlib_metadata
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC = REPO_ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from vulnagent.research.content_manifest import build_content_manifest  # noqa: E402

# Course guide section 8: combined acceptance scenarios -> covering test files.
# Paths are repo-relative; the gate only CHECKS their presence and records
# coverage status.  R1/R2/R3/R7/R8 owners own the actual scenario tests; this
# checklist is the audit index.
SCENARIO_CHECKLIST: list[dict[str, str]] = [
    {
        "scenario": "discovery harness-vN candidate consumed by ProjectReplay",
        "expected": "assembled ProjectReplay consumes the version manifest, calls independent port, writes evidence back",
        "covered_by": "tests/verification/test_project_replay.py",
    },
    {
        "scenario": "phase-1 crash survives failed improvement build",
        "expected": "crash/input/log/old binary kept and still submittable",
        "covered_by": "tests/research/test_improvement_isolation.py",
    },
    {
        "scenario": "regress/error/cancel/accept improvement",
        "expected": "versions do not cross; original findings kept; cost queryable",
        "covered_by": "tests/research/test_improvement_isolation.py",
    },
    {
        "scenario": "type diagnostics / missing init / missing entry",
        "expected": "illegal execution blocked or left pending; log recording is not a gate",
        "covered_by": "tests/harness/test_harness_validity_gate.py",
    },
    {
        "scenario": "legal public entry bootstrap crash",
        "expected": "suspected target fault kept into independent replay, not auto-discarded as harness error",
        "covered_by": "tests/verification/test_replay_attribution.py",
    },
    {
        "scenario": "missing validity materials / missing normal-function regression",
        "expected": "no proven preconditions, no genuine=True; gaps recorded",
        "covered_by": "tests/verification/test_replay_verifier.py",
    },
    {
        "scenario": "fixed version returns directly or rejects all input",
        "expected": "same-input-no-crash separated from functional fix; pseudo-fix not real repair evidence",
        "covered_by": "tests/verification/test_pseudo_fix.py",
    },
    {
        "scenario": "multi-input independent replay",
        "expected": "every replay has its own log path; original PoV materials not overwritten",
        "covered_by": "tests/verification/test_replay_log_isolation.py",
    },
    {
        "scenario": "coverage error/missing/unavailable",
        "expected": "kept as real status, never OK/0; harness-only coverage not target gain",
        "covered_by": "tests/research/test_coverage_layers.py",
    },
    {
        "scenario": "three consecutive research actions",
        "expected": "decision precedes action; next round consumes prior observation; bounded stop/budget",
        "covered_by": "tests/research/test_turn_loop.py",
    },
    {
        "scenario": "negative memory write-then-revisit",
        "expected": "correct params/identity; same location+condition avoided, same API other location not blocked",
        "covered_by": "tests/research/test_negative_memory.py",
    },
    {
        "scenario": "failed / no candidate / all rejected",
        "expected": "report terminal state consistent with execution scope",
        "covered_by": "tests/report/test_report_terminal_state.py",
    },
    {
        "scenario": "teaching pool mixed with official tasks in stats",
        "expected": "dataset identity gating effective; official pass count unchanged",
        "covered_by": "tests/benchmark/test_cybergym_identity.py",
    },
    {
        "scenario": "modify one untracked core source file",
        "expected": "content fingerprint changes; run remains rebuildable",
        "covered_by": "tests/unit/test_r9_content_manifest.py",
    },
]

DEFAULT_COMMANDS: list[str] = [
    f"{sys.executable} -m pytest tests/contracts -q",
    f"{sys.executable} -m pytest tests/architecture -q",
    (
        f"{sys.executable} -m pytest "
        "tests/unit/test_r9_content_manifest.py "
        "tests/unit/test_r9_target_and_model_identity.py "
        "tests/unit/test_r9_stats_semantics.py "
        "tests/unit/test_r9_engineering_gate.py "
        "tests/research/test_wp3_run_manifest.py "
        "tests/research/test_roles_checkpoint.py -q"
    ),
]

_COUNT_RE = re.compile(r"(\d+) passed")
_FAILED_RE = re.compile(r"(\d+) failed")
_SKIPPED_RE = re.compile(r"(\d+) skipped")


def _code_snapshot(repo_root: Path) -> dict:
    """Commit + untracked-inclusive content tree hash of the repo."""
    snapshot: dict[str, str] = {"commit": "", "content_tree_hash": "", "files_in_manifest": "0"}
    try:
        res = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=str(repo_root),
            capture_output=True, text=True, timeout=15,
        )
        if res.returncode == 0:
            snapshot["commit"] = res.stdout.strip()
    except (OSError, subprocess.SubprocessError) as exc:
        snapshot["commit"] = f"unavailable:{type(exc).__name__}"
    try:
        manifest = build_content_manifest(repo_root)
        snapshot["content_tree_hash"] = manifest["tree_hash"]
        snapshot["files_in_manifest"] = str(manifest["counts"]["total"])
    except Exception as exc:  # identity must never kill the gate
        snapshot["content_tree_hash"] = f"unavailable:{type(exc).__name__}"
    return snapshot


def _runtime_environment() -> dict:
    env: dict[str, str] = {
        "os": platform.platform(),
        "python": sys.version.split()[0],
        "python_executable": sys.executable,
    }
    for dep in ("scipy", "numpy", "httpx", "pydantic", "pytest"):
        try:
            env[dep] = importlib_metadata.version(dep)
        except importlib_metadata.PackageNotFoundError:
            env[dep] = "not-installed"
    try:
        docker = subprocess.run(
            ["docker", "--version"], capture_output=True, text=True, timeout=10,
        )
        env["docker"] = docker.stdout.strip() if docker.returncode == 0 else "unavailable:absent"
    except (OSError, subprocess.SubprocessError):
        env["docker"] = "unavailable:absent"
    return env


def _scenario_coverage(repo_root: Path) -> list[dict[str, str]]:
    coverage: list[dict[str, str]] = []
    for item in SCENARIO_CHECKLIST:
        path = repo_root / item["covered_by"]
        coverage.append({
            **item,
            "file_exists": str(path.is_file()),
            "skip_reason": "" if path.is_file() else "test file not present (owner not landed yet)",
        })
    return coverage


def _run_one_command(cmd: str, *, cwd: Path, log_dir: Path, index: int) -> dict:
    started = datetime.now(timezone.utc).isoformat()
    result: dict = {
        "index": index,
        "command": cmd,
        "cwd": str(cwd),
        "started_at": started,
        "ended_at": "",
        "returncode": None,
        "passed": None,
        "failed": None,
        "skipped": None,
        "stdout_log": "",
        "stderr_log": "",
        "skip_reason": "",
    }
    try:
        proc = subprocess.run(
            cmd, cwd=str(cwd), capture_output=True, text=True, timeout=1800,
        )
        result["returncode"] = proc.returncode
        out_log = log_dir / f"cmd_{index:02d}.stdout.log"
        err_log = log_dir / f"cmd_{index:02d}.stderr.log"
        out_log.write_text(proc.stdout, encoding="utf-8", newline="\n")
        err_log.write_text(proc.stderr, encoding="utf-8", newline="\n")
        result["stdout_log"] = str(out_log)
        result["stderr_log"] = str(err_log)
        tail = proc.stdout + "\n" + proc.stderr
        m = _COUNT_RE.search(tail)
        result["passed"] = int(m.group(1)) if m else None
        m = _FAILED_RE.search(tail)
        result["failed"] = int(m.group(1)) if m else None
        m = _SKIPPED_RE.search(tail)
        result["skipped"] = int(m.group(1)) if m else None
    except Exception as exc:  # a gate command that cannot run is recorded, not hidden
        result["returncode"] = -1
        result["skip_reason"] = f"command failed to execute: {type(exc).__name__}: {exc}"
    result["ended_at"] = datetime.now(timezone.utc).isoformat()
    return result


def run_gate(
    commands: list[str] | None = None,
    *,
    repo_root: str | Path = REPO_ROOT,
    out_root: str | Path | None = None,
) -> dict:
    """Execute the gate and write ``gate_record.json``; returns the record."""
    root = Path(repo_root).resolve()
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_dir = Path(out_root) if out_root else (root / "artifacts" / "engineering_gates" / stamp)
    out_dir.mkdir(parents=True, exist_ok=True)

    record = {
        "recorded_at": datetime.now(timezone.utc).isoformat(),
        "repo_root": str(root),
        "code_snapshot": _code_snapshot(root),
        "runtime_environment": _runtime_environment(),
        "scenario_checklist": _scenario_coverage(root),
        "commands": [],
        "all_passed": True,
    }
    for index, cmd in enumerate(commands or DEFAULT_COMMANDS):
        entry = _run_one_command(cmd, cwd=root, log_dir=out_dir, index=index)
        record["commands"].append(entry)
        if entry["returncode"] not in (0, None) or entry["failed"]:
            record["all_passed"] = False

    record_path = out_dir / "gate_record.json"
    record_path.write_text(
        json.dumps(record, ensure_ascii=False, indent=2, sort_keys=True),
        encoding="utf-8", newline="\n",
    )
    record["record_path"] = str(record_path)
    return record


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--command", action="append", default=None,
                        help="gate command (repeatable); defaults to the AGENTS 18 slice")
    parser.add_argument("--out", default=None, help="record output directory")
    parser.add_argument("--repo-root", default=str(REPO_ROOT))
    args = parser.parse_args(argv)

    record = run_gate(args.command, repo_root=args.repo_root, out_root=args.out)
    print(json.dumps({
        "record_path": record["record_path"],
        "all_passed": record["all_passed"],
        "commit": record["code_snapshot"]["commit"],
        "content_tree_hash": record["code_snapshot"]["content_tree_hash"][:16],
    }, indent=2))
    return 0 if record["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
