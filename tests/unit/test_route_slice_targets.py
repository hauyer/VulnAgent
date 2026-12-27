"""Static route/handler discovery for the JS/TS slicer (no Node required).

These pin the three inputs that decide whether the slicer ever sees a handler:
declaration lines, handler lines, and one-hop local imports.
"""

from __future__ import annotations

from pathlib import Path

from vulnagent.benchmark.route_slice_targets import (
    exported_handler_lines,
    local_import_targets,
    route_declaration_lines,
    route_points_for_text,
)

ROUTES = """\
import express from "express";

const app = express();
const authApp = express();
const cache = new Map();

app.get("/a", handler);
router.post("/b", handler);
authApp.delete("/c", handler);
this.app.use("/d", middleware);
fastify.route({ method: "GET", url: "/e", handler });
cache.get("k");
headers.get("x");
"""

HANDLERS = """\
import { x } from "./x";

export async function runController(req, res) {
  return res;
}

export const otherController = async (req, res) => res;

export default function main() {
  return 1;
}

class Node {
  async execute() {
    return 2;
  }
}
"""


def test_route_declarations_are_real_call_sites() -> None:
    assert route_declaration_lines(ROUTES) == [7, 8, 9, 10, 11]


def test_route_declaration_rejects_container_get() -> None:
    text = 'cache.get("/k");\nheaders.get("x");\nurl.searchParams.get("q");\n'
    assert route_declaration_lines(text) == []


def test_exported_and_class_handlers() -> None:
    lines = exported_handler_lines(HANDLERS)
    assert 3 in lines
    assert 7 in lines
    assert 9 in lines
    # ``execute`` is a class-level handler even though it is not exported.
    assert 14 in lines


def test_route_points_prefers_declarations_then_anomaly_then_handlers() -> None:
    points = route_points_for_text(ROUTES, anomaly_line=0)
    assert points == [7, 8, 9, 10]


def test_route_points_without_any_declaration_is_empty() -> None:
    # Slicing ``line=1`` here would only produce ``no_enclosing_handler``.
    assert route_points_for_text("import a from 'b';\nconst x = 1;\n") == []


def test_route_points_keeps_anomaly_line_when_it_differs() -> None:
    text = 'router.get("/a", handler);\n'
    assert route_points_for_text(text, anomaly_line=40, limit=4) == [1, 40]


def _tree(tmp_path: Path) -> Path:
    (tmp_path / "routes").mkdir()
    (tmp_path / "controllers").mkdir()
    (tmp_path / "controllers" / "exec.ts").write_text("export const a = 1;\n")
    (tmp_path / "controllers" / "helper.js").write_text("module.exports = {};\n")
    (tmp_path / "controllers" / "index.ts").write_text("export default 1;\n")
    return tmp_path


def test_local_imports_resolve_extensionless_and_index(tmp_path: Path) -> None:
    _tree(tmp_path)
    text = (
        'import { run } from "../controllers/exec";\n'
        'const helper = require("../controllers/helper");\n'
        'import dir from "../controllers";\n'
    )
    (tmp_path / "routes" / "run.ts").write_text(text)
    assert local_import_targets("routes/run.ts", text, tmp_path) == [
        "controllers/exec.ts",
        "controllers/helper.js",
        "controllers/index.ts",
    ]


def test_local_imports_skip_packages_and_escapes(tmp_path: Path) -> None:
    _tree(tmp_path)
    text = (
        'import express from "express";\n'
        'import fs from "node:fs";\n'
        'import out from "../../outside";\n'
        'import self from "./run";\n'
    )
    (tmp_path / "routes" / "run.ts").write_text(text)
    assert local_import_targets("routes/run.ts", text, tmp_path) == ["routes/run.ts"]


def test_local_imports_only_return_existing_files(tmp_path: Path) -> None:
    _tree(tmp_path)
    text = 'import missing from "../controllers/missing";\n'
    assert local_import_targets("routes/run.ts", text, tmp_path) == []


def test_local_import_limit_is_respected(tmp_path: Path) -> None:
    _tree(tmp_path)
    text = (
        'import a from "../controllers/exec";\n'
        'import b from "../controllers/helper";\n'
        'import c from "../controllers";\n'
    )
    assert len(local_import_targets("routes/run.ts", text, tmp_path, limit=2)) == 2


def test_file_based_router_exports_are_route_points() -> None:
    text = "export async function GET(request) {\n  return Response.json({});\n}\n"
    assert route_declaration_lines(text) == [1]


def test_nestjs_decorators_are_route_points() -> None:
    text = (
        "@Controller('')\n"
        "export class AppController {\n"
        "  @Get(':id')\n"
        "  findOne() {}\n"
        "}\n"
    )
    assert route_declaration_lines(text) == [1, 3]


def test_plain_exported_helper_is_not_a_route_point() -> None:
    text = "export async function loadUser() {\n}\n"
    assert route_declaration_lines(text) == []