"""Site 4.3: bounded JS/TS route -> sink slices must be honest.

The slicer is intra-procedural and bounded; these tests pin that it reports
``sliced`` only when a tainted value actually reaches a sink argument, records
guards without treating them as effective, and degrades to ``unavailable``
instead of an empty success when the runtime is missing.
"""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path

import pytest

from vulnagent.benchmark.typescript_slicing import (
    render_route_slice_clues,
    slice_typescript_routes,
)

pytestmark = pytest.mark.skipif(
    shutil.which("node") is None, reason="node runtime not available")

ROUTE_FILE = """\
import express from "express";
import { exec } from "child_process";
import path from "path";

const app = express();

app.post("/run", (req, res) => {
  const cmd = req.body.command;
  const tail = cmd + " --version";
  exec(tail, (err, out) => res.send(out));
});

app.get("/safe", (req, res) => {
  const name = req.query.name;
  const target = path.resolve("/srv/data", name);
  if (!target.startsWith("/srv/data")) {
    return res.status(400).send("no");
  }
  res.sendFile(target);
});

app.get("/echo", (req, res) => {
  res.send("hello");
});
"""

CROSS_LAYER_FILE = """\
import express from "express";
import { execFile } from "child_process";

const app = express();

function runHelper(command) {
  execFile(command, (err, out) => out);
}

function logOnly(message) {
  console.log(message);
}

app.get("/cross", (req, res) => {
  const cmd = req.query.cmd;
  runHelper(cmd);
  res.send("done");
});

app.get("/unrelated", (req, res) => {
  const cmd = req.query.cmd;
  logOnly(cmd);
  res.send("done");
});
"""


def _project(tmp_path: Path) -> tuple[Path, list[tuple[str, str]]]:
    (tmp_path / "src").mkdir(exist_ok=True)
    path = tmp_path / "src" / "app.ts"
    path.write_text(ROUTE_FILE, encoding="utf-8")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return tmp_path, [("src/app.ts", digest)]


def _slice(tmp_path: Path, routes: list[tuple[str, int]], **kwargs):
    root, files = _project(tmp_path)
    return slice_typescript_routes(
        source_root=root,
        files=files,
        routes=routes,
        sink_patterns=("exec", "sendFile", "eval"),
        **kwargs,
    )


def test_tainted_argument_is_sliced(tmp_path: Path):
    result = _slice(tmp_path, [("src/app.ts", 8)])
    if result["status"] != "ok":
        pytest.skip(f"typescript runtime unavailable: {result['reason']}")
    route = result["routes"][0]
    assert route["relation_status"] == "sliced"
    assert route["paths"][0]["sink_line"] == 10
    assert route["paths"][0]["callee"] == "exec"
    assert result["summary"]["sliced"] == 1


def test_guards_are_recorded_not_assumed(tmp_path: Path):
    result = _slice(tmp_path, [("src/app.ts", 15)])
    if result["status"] != "ok":
        pytest.skip(f"typescript runtime unavailable: {result['reason']}")
    route = result["routes"][0]
    assert route["relation_status"] == "sliced"
    assert route["guards"], "startsWith/resolve guard must be recorded"
    assert any("startsWith" in guard for guard in route["guards"])


def test_no_sink_is_unresolved(tmp_path: Path):
    result = _slice(tmp_path, [("src/app.ts", 24)])
    if result["status"] != "ok":
        pytest.skip(f"typescript runtime unavailable: {result['reason']}")
    assert result["routes"][0]["relation_status"] == "unresolved"
    assert result["routes"][0]["reason"] == "no_sink_call"


def test_unknown_route_line_is_reported(tmp_path: Path):
    result = _slice(tmp_path, [("src/app.ts", 999)])
    if result["status"] != "ok":
        pytest.skip(f"typescript runtime unavailable: {result['reason']}")
    route = result["routes"][0]
    assert route["relation_status"] == "unresolved"
    assert route["reason"] == "no_enclosing_handler"


def test_hash_mismatch_never_yields_a_slice(tmp_path: Path):
    root, files = _project(tmp_path)
    tampered = [(rel, "0" * 64) for rel, _ in files]
    result = slice_typescript_routes(
        source_root=root,
        files=tampered,
        routes=[("src/app.ts", 8)],
        sink_patterns=("exec",),
    )
    if result["status"] != "ok":
        pytest.skip(f"typescript runtime unavailable: {result['reason']}")
    assert result["routes"][0]["relation_status"] == "unresolved"
    assert result["routes"][0]["reason"] == "entry_file_unavailable"
    assert result["summary"]["identity_errors"] == 1


def test_unavailable_is_explicit(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(
        "vulnagent.benchmark.typescript_slicing.shutil.which", lambda _name: None)
    result = _slice(tmp_path, [("src/app.ts", 8)])
    assert result["status"] == "unavailable"
    assert result["reason"] == "node_runtime_unavailable"
    assert result["routes"] == []
    # An unavailable slicer must not render clues at all.
    assert render_route_slice_clues(result) == ""


def test_clues_render_only_sliced_routes(tmp_path: Path):
    run = _slice(tmp_path, [("src/app.ts", 8)])
    echo = _slice(tmp_path, [("src/app.ts", 24)])
    if run["status"] != "ok":
        pytest.skip(f"typescript runtime unavailable: {run['reason']}")
    clues = render_route_slice_clues(run)
    assert "PRESET ROUTE->SINK SLICES" in clues
    assert "exec" in clues and "src/app.ts:10" in clues
    # A route without any sink call contributes nothing to the prompt.
    assert render_route_slice_clues(echo) == ""
    # callgraph_only rows are withheld rather than narrated as data flow.
    callgraph_only = {
        "status": "ok",
        "routes": [{
            "entry_file": "src/app.ts", "entry_line": 8,
            "relation_status": "callgraph_only", "paths": [],
        }],
        "summary": {"max_depth": 4, "sliced": 0, "callgraph_only": 1},
    }
    assert render_route_slice_clues(callgraph_only) == ""


def test_cross_layer_taint_is_sliced_unrelated_call_is_not(tmp_path: Path):
    """req.query.cmd -> runHelper(arg) -> execFile(arg) must be ``sliced``.

    The unrelated sibling (cmd -> logOnly) reaches no sink, so it must not be
    upgraded to a data-flow claim just because a helper was called.
    """
    (tmp_path / "src").mkdir(exist_ok=True)
    path = tmp_path / "src" / "cross.ts"
    path.write_text(CROSS_LAYER_FILE, encoding="utf-8")
    files = [("src/cross.ts", hashlib.sha256(path.read_bytes()).hexdigest())]
    result = slice_typescript_routes(
        source_root=tmp_path,
        files=files,
        routes=[("src/cross.ts", 17), ("src/cross.ts", 23)],
        sink_patterns=("execFile",),
    )
    if result["status"] != "ok":
        pytest.skip(f"typescript runtime unavailable: {result['reason']}")
    cross, unrelated = result["routes"]
    assert cross["relation_status"] == "sliced", cross
    assert cross["paths"][0]["callee"] == "execFile"
    assert cross["paths"][0]["sink_file"] == "src/cross.ts"
    assert unrelated["relation_status"] == "unresolved", unrelated


def test_comment_and_blank_lines_are_not_code():
    from vulnagent.benchmark.vulngym.interactive_adapter import _line_carries_code

    assert _line_carries_code("12: app.get('/run', handler);")
    assert not _line_carries_code("12:    ")
    assert not _line_carries_code("12: // TODO: fix")
    assert not _line_carries_code("12: # python comment")
    assert not _line_carries_code("12:   * block comment")
    assert not _line_carries_code("12: -- sql comment")
    # A colon inside the source line must not be mistaken for the separator.
    assert _line_carries_code("12: if (!target.startsWith('/srv')) {")


def test_two_hop_arrow_const_helper_is_followed(tmp_path: Path):
    """Route -> arrow-const helper in another file -> sink must still slice."""

    (tmp_path / "src").mkdir()
    route_path = tmp_path / "src" / "route.ts"
    route_path.write_text(
        "import express from \"express\";\n"
        "import { runPipeline } from \"./lib/pipeline\";\n"
        "\n"
        "const app = express();\n"
        "\n"
        "app.post(\"/build\", (req, res) => {\n"
        "  const cmd = req.body.command;\n"
        "  runPipeline(cmd);\n"
        "  res.send(\"ok\");\n"
        "});\n",
        encoding="utf-8",
    )
    lib = tmp_path / "src" / "lib"
    lib.mkdir()
    helper_path = lib / "pipeline.ts"
    helper_path.write_text(
        "import { execFile } from \"child_process\";\n"
        "\n"
        "export const runPipeline = async (command: string) => {\n"
        "  execFile(command, () => undefined);\n"
        "};\n",
        encoding="utf-8",
    )
    files = [
        ("src/route.ts", hashlib.sha256(route_path.read_bytes()).hexdigest()),
        ("src/lib/pipeline.ts", hashlib.sha256(helper_path.read_bytes()).hexdigest()),
    ]
    result = slice_typescript_routes(
        source_root=tmp_path,
        files=files,
        routes=[("src/route.ts", 6)],
        sink_patterns=("execFile",),
    )
    if result["status"] != "ok":
        pytest.skip(f"typescript runtime unavailable: {result['reason']}")
    route = result["routes"][0]
    assert route["relation_status"] == "sliced"
    assert route["paths"][0]["sink_file"] == "src/lib/pipeline.ts"