"""Wave 3: target-code micro-execution benign vs adversarial differential."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from vulnagent.research.target_micro_exec import (
    TargetMicroExecEngine,
    _typescript_entry,
    detect_sink_kind,
    run_target_micro_exec_batch,
)

VULN_PY = """import subprocess


def run_command(cmd):
    return subprocess.run(cmd, shell=True)
"""

GUARDED_PY = """import os


def read_user(root, name):
    if ".." in name or "/" in name:
        raise ValueError("blocked traversal")
    path = os.path.join(root, name)
    return open(path, "rb").read()
"""

MISSING_DEP_PY = """import flask


def handler(name):
    return flask.abort(400)
"""


def _write(tmp_path: Path, name: str, source: str) -> Path:
    root = tmp_path / "repo"
    root.mkdir(parents=True, exist_ok=True)
    (root / name).write_text(source, encoding="utf-8")
    return root


def test_detect_sink_kind_prefers_source_call_then_category() -> None:
    assert detect_sink_kind("subprocess.run(cmd, shell=True)") == "command_injection"
    assert detect_sink_kind("return open(path, 'rb').read()") == "path_traversal"
    assert detect_sink_kind("urlopen(user_url)") == "ssrf"
    assert detect_sink_kind("eval(expr)") == "code_exec"
    assert detect_sink_kind("", category_text="OS command injection in handler") == "command_injection"
    assert detect_sink_kind("x = 1", category_text="nothing risky") == ""


def test_python_vulnerable_command_injection_is_target_confirmed(tmp_path: Path) -> None:
    root = _write(tmp_path, "app.py", VULN_PY)
    with TargetMicroExecEngine(root, workspace_parent=tmp_path / "ws") as engine:
        result = engine.evaluate(
            {
                "entry_file": "app.py",
                "entry_line": 4,
                "sink_file": "app.py",
                "sink_line": 5,
                "claim_brief": "cmd reaches subprocess.run",
            },
            candidate_id="c-py-vuln",
        )
    assert result.status == "target_confirmed"
    assert result.target_confirmed is True
    assert result.target_refuted is False
    assert result.benign_clean is True
    assert result.runtime == "python"
    assert result.kind == "command_injection"
    assert result.sink_hits
    assert any(hit.get("dangerous") for hit in result.sink_hits)
    assert result.as_dict()["status"] == "target_confirmed"


def test_python_guarded_traversal_is_target_refuted(tmp_path: Path) -> None:
    root = _write(tmp_path, "guarded.py", GUARDED_PY)
    with TargetMicroExecEngine(root, workspace_parent=tmp_path / "ws") as engine:
        result = engine.evaluate(
            {
                "entry_file": "guarded.py",
                "entry_line": 4,
                "sink_file": "guarded.py",
                "sink_line": 8,
                "claim_brief": "path traversal into open()",
            },
            candidate_id="c-py-guard",
        )
    assert result.status == "target_refuted"
    assert result.target_refuted is True
    assert result.target_confirmed is False
    assert result.benign_clean is True
    assert result.adversarial.get("guard_rejected") is True
    assert result.reason == "target_guard_rejected_adversarial_payload"


def test_python_missing_dependency_is_runtime_unavailable_not_scored(tmp_path: Path) -> None:
    root = _write(tmp_path, "needs_flask.py", MISSING_DEP_PY)
    with TargetMicroExecEngine(root, workspace_parent=tmp_path / "ws") as engine:
        result = engine.evaluate(
            {
                "entry_file": "needs_flask.py",
                "entry_line": 4,
                "sink_file": "needs_flask.py",
                "sink_line": 5,
                "claim_brief": "path traversal in handler",
            },
            category_text="path traversal",
            candidate_id="c-missing",
        )
    assert result.status == "runtime_unavailable"
    assert result.target_confirmed is False
    assert result.target_refuted is False
    assert result.reason.startswith("runtime_unavailable:import_missing:flask")


def test_batch_updates_score_and_telemetry_only_for_executed_verdicts(tmp_path: Path) -> None:
    root = _write(tmp_path, "app.py", VULN_PY)
    (root / "guarded.py").write_text(GUARDED_PY, encoding="utf-8")
    records = [
        {
            "key": ("app.py", 4, "app.py", 5),
            "score": 2.0,
            "note": "OS command injection in run_command",
        },
        {
            "key": ("guarded.py", 4, "guarded.py", 8),
            "score": 2.0,
            "note": "path traversal in read_user",
        },
    ]
    _results, telemetry = run_target_micro_exec_batch(
        records,
        root,
        max_candidates=8,
        workspace_parent=tmp_path / "ws",
    )
    assert telemetry["target_micro_exec_attempted"] == 2
    assert telemetry["target_confirmed"] == 1
    assert telemetry["target_refuted"] == 1
    assert telemetry["runtime_unavailable"] == 0
    assert telemetry["inconclusive"] == 0
    assert telemetry["score_changed"] == 2
    assert telemetry["generic_micro_probe_used_for_ranking"] is False
    assert records[0]["score"] == pytest.approx(2.75)
    assert records[1]["score"] == pytest.approx(0.5)
    assert records[0]["target_micro_exec"]["target_confirmed"] is True
    assert records[1]["target_micro_exec"]["target_refuted"] is True


def _node_ready() -> bool:
    if shutil.which("node") is None:
        return False
    try:
        return _typescript_entry(Path(__file__).resolve().parents[2]) is not None
    except Exception:  # noqa: BLE001
        return False


NODE_VULN = """const cp = require('child_process');
function handler(req, res) {
  const cmd = String(req.query.cmd || '');
  return cp.exec(cmd);
}
"""

NODE_GUARDED = """const fs = require('fs');
const path = require('path');
function handler(req, res) {
  const name = String(req.query.name || '');
  if (name.includes('..') || name.includes('/')) {
    throw new Error('blocked traversal');
  }
  return fs.readFileSync(path.join(process.cwd(), 'public', name), 'utf8');
}
"""


@pytest.mark.skipif(not _node_ready(), reason="node/typescript runtime not available")
def test_node_command_injection_is_target_confirmed(tmp_path: Path) -> None:
    root = _write(tmp_path, "handler.js", NODE_VULN)
    with TargetMicroExecEngine(root, workspace_parent=tmp_path / "ws") as engine:
        result = engine.evaluate(
            {
                "entry_file": "handler.js",
                "entry_line": 2,
                "sink_file": "handler.js",
                "sink_line": 4,
                "claim_brief": "OS command injection via req.query.cmd",
            },
            category_text="command injection",
            candidate_id="c-node-vuln",
        )
    assert result.runtime == "node"
    assert result.status == "target_confirmed"
    assert result.target_confirmed is True
    assert result.benign_clean is True
    assert any(hit.get("dangerous") for hit in result.sink_hits)


@pytest.mark.skipif(not _node_ready(), reason="node/typescript runtime not available")
def test_node_guarded_path_traversal_is_target_refuted(tmp_path: Path) -> None:
    root = _write(tmp_path, "handler.js", NODE_GUARDED)
    with TargetMicroExecEngine(root, workspace_parent=tmp_path / "ws") as engine:
        result = engine.evaluate(
            {
                "entry_file": "handler.js",
                "entry_line": 3,
                "sink_file": "handler.js",
                "sink_line": 8,
                "claim_brief": "path traversal via req.query.name",
            },
            category_text="path traversal",
            candidate_id="c-node-guard",
        )
    assert result.runtime == "node"
    assert result.status == "target_refuted"
    assert result.target_refuted is True
    assert result.target_confirmed is False
    assert result.benign_clean is True
    assert result.adversarial.get("guard_rejected") is True