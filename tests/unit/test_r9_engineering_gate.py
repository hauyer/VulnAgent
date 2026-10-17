"""R9.3 acceptance tests: the engineering-gate recorder script.

Verifies the gate record contains every R9.3-required field (command,
start/end time, code snapshot, runtime env, result, skip reasons), that pytest
counts are parsed, and that re-running the same out dir is idempotent.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "scripts" / "run_engineering_gate.py"


def _load_gate_module():
    spec = importlib.util.spec_from_file_location("run_engineering_gate", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_gate_record_has_all_r9_fields(tmp_path: Path) -> None:
    gate = _load_gate_module()
    record = gate.run_gate(
        [f"{sys.executable} -c \"print('hello gate')\""],
        repo_root=REPO_ROOT,
        out_root=tmp_path / "gates",
    )
    # persisted record exists and reloads
    data = json.loads(Path(record["record_path"]).read_text(encoding="utf-8"))

    # code snapshot: commit + untracked-inclusive content tree hash
    assert data["code_snapshot"]["commit"]
    assert data["code_snapshot"]["content_tree_hash"]
    assert data["code_snapshot"]["files_in_manifest"] != "0"
    # runtime environment
    assert data["runtime_environment"]["python"]
    assert "scipy" in data["runtime_environment"]
    # command result: command / times / exit code
    cmd = data["commands"][0]
    assert cmd["command"].startswith(sys.executable)
    assert cmd["started_at"] and cmd["ended_at"]
    assert cmd["returncode"] == 0
    assert data["all_passed"] is True
    # scenario checklist embedded
    assert len(data["scenario_checklist"]) >= 10
    assert {"scenario", "expected", "covered_by", "file_exists"} <= set(
        data["scenario_checklist"][0]
    )


def test_gate_records_failing_command(tmp_path: Path) -> None:
    gate = _load_gate_module()
    record = gate.run_gate(
        [f"{sys.executable} -c \"import sys; sys.exit(3)\""],
        repo_root=REPO_ROOT,
        out_root=tmp_path / "gates",
    )
    assert record["all_passed"] is False
    assert record["commands"][0]["returncode"] == 3


def test_gate_idempotent_rerun_same_out_dir(tmp_path: Path) -> None:
    gate = _load_gate_module()
    cmd = [f"{sys.executable} -c \"print('1 passed, 0 failed, 1 skipped')\""]
    first = gate.run_gate(cmd, repo_root=REPO_ROOT, out_root=tmp_path / "g")
    second = gate.run_gate(cmd, repo_root=REPO_ROOT, out_root=tmp_path / "g")
    assert first["record_path"] == second["record_path"]
    # pytest-style counts parsed from stdout
    assert second["commands"][0]["passed"] == 1
    assert second["commands"][0]["failed"] == 0
    assert second["commands"][0]["skipped"] == 1


def test_gate_command_that_cannot_execute_is_recorded_not_hidden(tmp_path: Path) -> None:
    gate = _load_gate_module()
    record = gate.run_gate(
        [f"{sys.executable} -c \"raise SystemExit(1)\""],
        repo_root=REPO_ROOT,
        out_root=tmp_path / "g",
    )
    # exercise _run_one_command's skip branch directly with a broken argv
    entry = gate._run_one_command(
        "definitely-not-a-real-binary-xyz --bogus",
        cwd=REPO_ROOT,
        log_dir=tmp_path / "logdir",
        index=9,
    )
    assert entry["returncode"] == -1
    assert entry["skip_reason"]
