"""End-to-end wiring of ``_route_slice_clues`` on a multi-file Express project.

This is the regression for the three silent-zero bugs found on real
repositories: C/C++ sink names passed to a TS slicer, ``line=1`` seeds, and only
the route file being parsed. The fixture mirrors ``routes/run.ts ->
controllers/exec.ts``; the fixture's expected slice crosses that boundary.
"""

from __future__ import annotations

import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

from vulnagent.benchmark.vulngym.interactive_adapter import _route_slice_clues
from vulnagent.research.sink_catalog import (
    DANGEROUS_SINKS,
    JS_TS_SINK_BY_NAME,
    js_ts_sink_patterns,
)

pytestmark = pytest.mark.skipif(
    shutil.which("node") is None, reason="node runtime not available")

ROUTE_FILE = """\
import express from "express";
import { runCommand } from "../controllers/exec";

const router = express.Router();

router.get("/run", async (req, res) => {
  const cmd = req.query.cmd;
  const out = await runCommand(cmd);
  res.send(out);
});

router.get("/health", (req, res) => {
  res.send("ok");
});
"""

CONTROLLER_FILE = """\
import { execFile } from "child_process";

export async function runCommand(command: string): Promise<string> {
  return new Promise((resolve) => {
    execFile(command, (err, stdout) => resolve(stdout));
  });
}
"""


def _project(tmp_path: Path) -> Path:
    (tmp_path / "routes").mkdir()
    (tmp_path / "controllers").mkdir()
    (tmp_path / "routes" / "run.ts").write_text(ROUTE_FILE, encoding="utf-8")
    (tmp_path / "controllers" / "exec.ts").write_text(
        CONTROLLER_FILE, encoding="utf-8")
    return tmp_path


def _seed(relpath: str) -> SimpleNamespace:
    return SimpleNamespace(relpath=relpath)


def test_sink_catalog_owns_js_ts_sinks_and_not_the_c_names() -> None:
    patterns = js_ts_sink_patterns()
    assert "execFile" in patterns
    assert "fetch" in patterns
    assert "vm.runInContext" in patterns
    # The C/C++ libc catalog must not leak back into the slicer.
    c_names = {sink.name for sink in DANGEROUS_SINKS}
    assert "strcpy" not in patterns and "memcpy" not in patterns
    # ``unlink`` is the only name both surfaces legitimately share (C unlink(2)
    # and fs.unlink); anything else overlapping would be a copy-paste mistake.
    assert c_names & set(JS_TS_SINK_BY_NAME) == {"unlink"}
    # Under the helper's 64-pattern cap, so no family is dropped by truncation.
    assert len(patterns) <= 64


def test_cross_file_route_slice_is_found_and_reported(tmp_path: Path) -> None:
    root = _project(tmp_path)
    clues, telemetry = _route_slice_clues(
        root, [], seed_hits=[_seed("routes/run.ts")],
    )
    if telemetry["status"] != "ok":
        pytest.skip(f"slicer unavailable: {telemetry['slicer_reason']}")

    assert telemetry["sliced_count"] >= 1, telemetry
    assert telemetry["route_files"] == 1
    assert telemetry["import_files"] == 1, "1-hop controller import must be parsed"
    assert telemetry["routes_checked"] >= 2
    assert telemetry["clues_injected_chars"] > 0

    assert "controllers/exec.ts" in clues
    assert "execFile" in clues
    # The real declaration line (6), never the import line (1).
    assert "routes/run.ts:6" in clues
    # The unrelated /health route contributes nothing to the prompt.
    assert "/health" not in clues


def test_route_file_without_declarations_is_not_sliced_at_line_one(
    tmp_path: Path,
) -> None:
    root = _project(tmp_path)
    (root / "controllers" / "util.ts").write_text(
        'import fs from "node:fs";\nconst x = 1;\n', encoding="utf-8",
    )
    _, telemetry = _route_slice_clues(
        root, [], seed_hits=[_seed("controllers/util.ts")],
    )
    assert telemetry["status"] == "no_route_declarations"
    assert telemetry["routes_checked"] == 0
    assert telemetry["route_points_skipped"] == 1


def test_telemetry_records_an_unavailable_slicer(tmp_path: Path, monkeypatch) -> None:
    root = _project(tmp_path)
    monkeypatch.setattr(
        "vulnagent.benchmark.typescript_slicing.shutil.which", lambda _name: None)
    clues, telemetry = _route_slice_clues(
        root, [], seed_hits=[_seed("routes/run.ts")],
    )
    assert clues == ""
    assert telemetry["status"] == "unavailable"
    assert telemetry["slicer_reason"] == "node_runtime_unavailable"
    assert telemetry["files_scanned"] == 2
    assert telemetry["sliced_count"] == 0


PY_ROUTE_FILE = """\
from flask import Flask, request
import os

app = Flask(__name__)


@app.route("/run")
def run():
    cmd = request.args.get("cmd")
    return os.system(cmd)
"""


def test_python_route_file_is_sliced_into_the_same_telemetry(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(PY_ROUTE_FILE, encoding="utf-8")
    clues, telemetry = _route_slice_clues(
        tmp_path, [], seed_hits=[_seed("app.py")],
    )
    multilang = telemetry.get("multilang") or {}
    assert multilang["status"] == "ok", telemetry
    assert multilang["languages"]["python"] == 1
    assert multilang["sliced_count"] == 1
    assert "app.py" in clues and "os.system" in clues


def test_no_go_or_python_route_keeps_multilang_explicitly_empty(tmp_path: Path) -> None:
    root = _project(tmp_path)
    _, telemetry = _route_slice_clues(root, [], seed_hits=[_seed("routes/run.ts")])
    multilang = telemetry.get("multilang") or {}
    assert multilang["status"] == "no_route_declarations"
    assert multilang["routes_checked"] == 0