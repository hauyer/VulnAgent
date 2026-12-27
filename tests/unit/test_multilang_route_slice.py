"""4.3: Go/Python route -> sink clues must stay in the three honest tiers."""

from __future__ import annotations

import hashlib
from pathlib import Path

from vulnagent.benchmark.multilang_route_slice import (
    go_route_points,
    python_route_points,
    render_multilang_route_clues,
    slice_multilang_routes,
)

GO_APP = """\
package main

import (
\t"os/exec"
\t"net/http"
)

func runHandler(w http.ResponseWriter, r *http.Request) {
\tcmd := r.URL.Query().Get("cmd")
\tout, _ := exec.Command(cmd).Output()
\tw.Write(out)
}

func safeHandler(w http.ResponseWriter, r *http.Request) {
\tout, _ := exec.Command("ls").Output()
\tw.Write(out)
}

func main() {
\thttp.HandleFunc("/run", runHandler)
\thttp.HandleFunc("/safe", safeHandler)
\thttp.HandleFunc("/anon", func(w http.ResponseWriter, r *http.Request) {
\t\texec.Command(r.FormValue("x")).Run()
\t})
}
"""

PY_APP = """\
from flask import Flask, request
import os
import subprocess

app = Flask(__name__)


@app.route("/run")
def run():
    cmd = request.args.get("cmd")
    return os.system(cmd)


@app.route("/safe")
def safe():
    return os.system("ls")


@app.post("/exec")
def run_exec():
    target = request.form["target"]
    return subprocess.Popen(target)


@app.route("/quiet")
def quiet():
    return "ok"
"""


def _inventory(tmp_path: Path, name: str, text: str) -> list[tuple[str, str]]:
    (tmp_path / name).write_text(text, encoding="utf-8")
    digest = hashlib.sha256((tmp_path / name).read_bytes()).hexdigest()
    return [(name, digest)]


def _route_lines(text: str, *, python: bool) -> dict[str, int]:
    points = python_route_points(text) if python else go_route_points(text)
    return {function: line for line, _method, function in points}


def test_go_route_points_cover_stdlib_and_router(tmp_path: Path) -> None:
    lines = _route_lines(GO_APP, python=False)
    assert {"runHandler", "safeHandler", "func"} <= set(lines)


def test_python_route_points_map_decorator_to_function(tmp_path: Path) -> None:
    points = python_route_points(PY_APP)
    mapping = {(method, function) for _line, method, function in points}
    # ``@app.route`` without an explicit method is not assumed to be GET.
    assert ("ROUTE", "run") in mapping
    assert ("POST", "run_exec") in mapping


def test_go_request_value_reaching_sink_is_sliced(tmp_path: Path) -> None:
    files = _inventory(tmp_path, "main.go", GO_APP)
    lines = _route_lines(GO_APP, python=False)
    result = slice_multilang_routes(
        source_root=tmp_path,
        files=files,
        routes=[("main.go", lines["runHandler"]), ("main.go", lines["safeHandler"])],
    )
    assert result["status"] == "ok"
    sliced = [row for row in result["routes"] if row["relation_status"] == "sliced"]
    assert sliced, result["routes"]
    assert sliced[0]["paths"][0]["callee"].endswith("exec.Command")
    other = next(
        row for row in result["routes"] if row["entry_line"] == lines["safeHandler"]
    )
    assert other["relation_status"] == "callgraph_only"


def test_go_inline_handler_is_scanned(tmp_path: Path) -> None:
    files = _inventory(tmp_path, "main.go", GO_APP)
    lines = _route_lines(GO_APP, python=False)
    result = slice_multilang_routes(
        source_root=tmp_path, files=files, routes=[("main.go", lines["func"])]
    )
    assert result["routes"][0]["relation_status"] == "sliced"


def test_python_tainted_argument_is_sliced_and_constant_is_not(tmp_path: Path) -> None:
    files = _inventory(tmp_path, "app.py", PY_APP)
    lines = _route_lines(PY_APP, python=True)
    result = slice_multilang_routes(
        source_root=tmp_path,
        files=files,
        routes=[
            ("app.py", lines["run"]),
            ("app.py", lines["safe"]),
            ("app.py", lines["run_exec"]),
            ("app.py", lines["quiet"]),
        ],
    )
    status = {
        row["entry_line"]: row["relation_status"] for row in result["routes"]
    }
    assert status[lines["run"]] == "sliced"
    assert status[lines["safe"]] == "callgraph_only"
    assert status[lines["run_exec"]] == "sliced"
    assert status[lines["quiet"]] == "unresolved"


def test_hash_mismatch_is_reported_not_sliced(tmp_path: Path) -> None:
    _inventory(tmp_path, "app.py", PY_APP)
    lines = _route_lines(PY_APP, python=True)
    result = slice_multilang_routes(
        source_root=tmp_path,
        files=[("app.py", "0" * 64)],
        routes=[("app.py", lines["run"])],
    )
    assert result["routes"][0]["reason"] == "identity_mismatch"
    assert result["summary"]["identity_errors"] == 1


def test_unsupported_language_is_unresolved(tmp_path: Path) -> None:
    result = slice_multilang_routes(
        source_root=tmp_path, files=[], routes=[("app.rb", 3)]
    )
    assert result["routes"][0]["reason"] == "unsupported_language"


def test_clues_only_render_sliced_rows(tmp_path: Path) -> None:
    files = _inventory(tmp_path, "app.py", PY_APP)
    lines = _route_lines(PY_APP, python=True)
    result = slice_multilang_routes(
        source_root=tmp_path,
        files=files,
        routes=[("app.py", lines["run"]), ("app.py", lines["safe"])],
    )
    clues = render_multilang_route_clues(result)
    assert "os.system" in clues
    assert clues.count("- route") == 1