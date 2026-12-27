"""Offline contract tests for the unified multi-language program graph."""

from __future__ import annotations

from pathlib import Path

from vulnagent.research.program_graph import (
    MultiLangProgramGraph,
    build_program_graph,
)


def _write(root: Path, rel: str, text: str) -> None:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")


def _fixture_repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    _write(root, "app/__init__.py", "")
    _write(root, "app/api.py", """\
from fastapi import APIRouter, Depends
from .service import run_command

router = APIRouter()


def require_auth():
    return True


@router.get("/users/{uid}")
def get_user(uid: str):
    return load_user(uid)


@router.post("/admin", dependencies=[Depends(require_auth)])
def admin_action():
    return run_command("ls")


class UserService:
    def public_method(self):
        return self._internal()

    def _internal(self):
        return helper()
""")
    _write(root, "app/service.py", """\
def helper():
    return _private_helper()


def _private_helper():
    return None


def run_command(cmd):
    return helper()
""")
    _write(root, "web/routes.ts", """\
import { runShell } from './exec';

export function authMiddleware(req: any, res: any, next: any) {
  return next();
}

export async function listUsers(req: any, res: any) {
  return loadUsers(req.params.id);
}

export class Repo {
  public find(id: string) {
    return query(id);
  }
}

router.get('/api/users/:id', authMiddleware, listUsers);
app.post('/api/run', (req: any, res: any) => {
  runShell(req.body.cmd);
});
""")
    _write(root, "web/exec.ts", """\
export function runShell(command: string) {
  return execute(command);
}
""")
    _write(root, "cmd/server/main.go", """\
package main

import "net/http"

func helper() {}

func PublicHandler(w http.ResponseWriter, r *http.Request) {
    helper()
}

func main() {
    http.HandleFunc("/health", PublicHandler)
}
""")
    _write(root, "native/parser.c", """\
#include <stdlib.h>

static int internal(int x) {
    return x;
}

int parse_input(const char *s) {
    return internal(0);
}

int sink_fn(void) {
    return system("id");
}
""")
    return root


def test_python_routes_public_apis_and_cross_file_call_path(tmp_path: Path) -> None:
    graph = build_program_graph(_fixture_repo(tmp_path))

    routes = graph.extract_routes()
    by_handler = {route.handler: route for route in routes}
    assert by_handler["get_user"].method == "GET"
    assert by_handler["get_user"].path == "/users/{uid}"
    assert by_handler["get_user"].file == "app/api.py"
    assert by_handler["admin_action"].method == "POST"
    assert "require_auth" in by_handler["admin_action"].middlewares

    public_names = {item.qualname for item in graph.extract_public_apis()}
    assert "run_command" in public_names
    assert "UserService" in public_names
    assert "UserService.public_method" in public_names
    assert "_private_helper" not in public_names
    assert "UserService._internal" not in public_names

    path = graph.shortest_call_path("admin_action", "run_command", max_hops=2)
    assert path == [
        "app/api.py:admin_action",
        "app/service.py:run_command",
    ]
    chain = graph.shortest_call_path("run_command", "_private_helper", max_hops=2)
    assert chain == [
        "app/service.py:run_command",
        "app/service.py:helper",
        "app/service.py:_private_helper",
    ]
    assert graph.shortest_call_path("run_command", "_private_helper", max_hops=1) == []
    assert graph.shortest_call_path("get_user", "run_command") == []
    # self.method() resolves inside the caller's class.
    assert graph.shortest_call_path("public_method", "_internal", max_hops=1) == [
        "app/api.py:UserService.public_method",
        "app/api.py:UserService._internal",
    ]


def test_slice_contains_bounded_source_and_hash_provenance(tmp_path: Path) -> None:
    root = _fixture_repo(tmp_path)
    graph = MultiLangProgramGraph(root)
    sliced = graph.collect_k_hop_slice("admin_action", "run_command", max_hops=2)
    assert sliced.found is True
    assert sliced.files == ("app/api.py", "app/service.py")
    assert [node.id for node in sliced.nodes] == list(sliced.call_path)
    assert len(sliced.edges) == 1
    assert sliced.edges[0].resolved is True
    assert any("run_command(\"ls\")" in item.text for item in sliced.snippets)
    assert all(len(item.sha256) == 64 for item in sliced.snippets)
    missing = graph.collect_k_hop_slice("get_user", "run_command", max_hops=2)
    assert missing.found is False
    assert missing.call_path == ()


def test_javascript_typescript_routes_exports_and_inline_handler_call(tmp_path: Path) -> None:
    graph = build_program_graph(_fixture_repo(tmp_path))
    routes = graph.extract_routes()
    js_routes = {(route.method, route.path): route for route in routes if route.file == "web/routes.ts"}
    assert ("GET", "/api/users/:id") in js_routes
    get_route = js_routes[("GET", "/api/users/:id")]
    assert get_route.handler == "listUsers"
    assert get_route.handler_id == "web/routes.ts:listUsers"
    assert get_route.middlewares == ("authMiddleware",)
    assert ("POST", "/api/run") in js_routes
    inline_route = js_routes[("POST", "/api/run")]
    assert inline_route.handler_id.startswith("web/routes.ts:<route POST /api/run")
    assert graph.graph.has_edge(inline_route.handler_id, "web/exec.ts:runShell")

    apis = graph.extract_public_apis(file="web/routes.ts")
    names = {item.qualname for item in apis}
    assert "authMiddleware" in names
    assert "listUsers" in names
    assert "Repo" in names
    assert "Repo.find" in names
    assert graph.shortest_call_path("listUsers", "loadUsers", max_hops=1) == [
        "web/routes.ts:listUsers",
        "external:loadUsers",
    ]
    assert graph.graph.has_edge("web/routes.ts:Repo.find", "external:query")


def test_go_and_c_parsed_symbols_routes_and_call_edges(tmp_path: Path) -> None:
    graph = build_program_graph(_fixture_repo(tmp_path))
    go_routes = graph.extract_routes(framework="go_net_http")
    assert any(
        route.method == "ANY"
        and route.path == "/health"
        and route.handler == "PublicHandler"
        and route.handler_id == "cmd/server/main.go:PublicHandler"
        for route in go_routes
    )
    go_public = {item.qualname for item in graph.extract_public_apis(file="cmd/server/main.go")}
    assert "PublicHandler" in go_public
    assert "helper" not in go_public
    assert graph.shortest_call_path("PublicHandler", "helper", max_hops=1) == [
        "cmd/server/main.go:PublicHandler",
        "cmd/server/main.go:helper",
    ]

    c_public = {item.qualname for item in graph.extract_public_apis(file="native/parser.c")}
    assert "parse_input" in c_public
    assert "sink_fn" in c_public
    assert "internal" not in c_public
    assert graph.shortest_call_path("parse_input", "internal", max_hops=1) == [
        "native/parser.c:parse_input",
        "native/parser.c:internal",
    ]
    assert graph.graph.edges[
        "native/parser.c:sink_fn", "external:system"
    ]["resolved"] is False


def test_graph_is_deterministic_and_records_syntax_failures(tmp_path: Path) -> None:
    root = _fixture_repo(tmp_path)
    _write(root, "app/broken.py", "def broken(:\n    pass\n")
    first = build_program_graph(root)
    second = build_program_graph(root)
    assert first.files_indexed == second.files_indexed
    assert [item.id for item in first.symbols()] == [item.id for item in second.symbols()]
    assert [item.as_dict() for item in first.extract_routes()] == [
        item.as_dict() for item in second.extract_routes()
    ]
    assert [edge.as_dict() for edge in first.call_edges()] == [
        edge.as_dict() for edge in second.call_edges()
    ]
    assert any(item["file"] == "app/broken.py" for item in first.parse_failures)
    # Answers/ground-truth directories are excluded from admission.
    _write(root, "answers/leak.py", "def leaked():\n    pass\n")
    assert "answers/leak.py" not in build_program_graph(root).files_indexed


def test_production_filter_excludes_tests_and_include_tests_opt_in(tmp_path: Path) -> None:
    from vulnagent.research.program_graph import iter_production_files

    root = _fixture_repo(tmp_path)
    _write(root, "tests/test_api.py", "def test_x():\n    pass\n")
    _write(root, "app/unit_tests/helper.py", "def fixture_helper():\n    pass\n")
    _write(root, "examples/demo.py", "def demo():\n    pass\n")
    _write(root, "scripts/tool.py", "def tool():\n    pass\n")
    _write(root, "app/conftest.py", "def conftest():\n    pass\n")
    _write(root, "tests/fuzzer/fuzz_gltf.cc", "void harness() {}\n")

    graph = build_program_graph(root)
    indexed = set(graph.files_indexed)
    assert "app/api.py" in indexed
    assert "tests/test_api.py" not in indexed
    assert "app/unit_tests/helper.py" not in indexed
    assert "examples/demo.py" not in indexed
    assert "scripts/tool.py" not in indexed
    assert "app/conftest.py" not in indexed

    opt_in = build_program_graph(root, include_tests=True)
    assert "tests/fuzzer/fuzz_gltf.cc" in opt_in.files_indexed
    assert "tests/test_api.py" in opt_in.files_indexed
    assert "tests/fuzzer/fuzz_gltf.cc" in {
        rel for rel, _ in iter_production_files(
            root, suffixes={".cc"}, include_tests=True)}

    # CI workflows are admitted only for config-surface callers.
    _write(root, ".github/workflows/ci.yml", "name: CI\n")
    assert ".github/workflows/ci.yml" not in {
        rel for rel, _ in iter_production_files(root, suffixes={".yml"})}
    assert ".github/workflows/ci.yml" in {
        rel for rel, _ in iter_production_files(
            root, suffixes={".yml"}, allow_ci=True)}