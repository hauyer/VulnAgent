"""Wave L3: deterministic call tracing and middleware extraction."""

from __future__ import annotations

from pathlib import Path

from vulnagent.research.call_graph import (
    build_python_call_graph,
    inspect_middleware_chain,
    trace_call_chain,
)


def _repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.py").write_text(
        "def sink(x):\n"
        "    return x\n"
        "def guard(x):\n"
        "    return sink(x)\n"
        "def route(x):\n"
        "    return guard(x)\n",
        encoding="utf-8",
    )
    (root / "server.ts").write_text(
        "app.use(authMiddleware);\n"
        "app.get('/users/:id', rateLimit, requireAdmin, (req, res) => {\n"
        "  res.send(service.load(req.params.id));\n"
        "});\n",
        encoding="utf-8",
    )
    return root


def test_python_graph_and_downstream_trace(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    edges = build_python_call_graph(root)
    assert {edge.caller for edge in edges} >= {"guard", "route"}
    traced = trace_call_chain(root, "route", direction="down", max_hops=3)
    assert traced["status"] == "ok"
    symbols = [path["symbols"] for path in traced["paths"]]
    assert ["route", "guard"] in symbols
    assert ["route", "guard", "sink"] in symbols


def test_upstream_trace_uses_real_callers(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    traced = trace_call_chain(root, "sink", direction="up", max_hops=2)
    assert traced["paths"]
    assert any("guard" in path["symbols"] for path in traced["paths"])


def test_middleware_extraction_reports_global_and_route_guards(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    result = inspect_middleware_chain(root, "server.ts", 2)
    assert result["status"] == "ok"
    assert any("authMiddleware" in item["text"] for item in result["global"])
    args = [item["arg"] for item in result["route"]]
    assert "rateLimit" in args
    assert "requireAdmin" in args


def test_missing_route_file_is_unavailable_not_guessed(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    result = inspect_middleware_chain(root, "../outside.ts", 1)
    assert result["status"] == "route_file_missing"
    assert result["global"] == []


def test_import_alias_and_state_bridge_are_real_edges(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "store.js").write_text(
        "export function saveUser(req) {\n"
        "  state.write('user', req.body);\n"
        "}\n"
        "export function writeSession(req) {\n"
        "  return req.body;\n"
        "}\n",
        encoding="utf-8",
    )
    (root / "read.js").write_text(
        "import { writeSession as persist } from './store';\n"
        "export function readUser() {\n"
        "  return state.get('user');\n"
        "}\n"
        "export function loadSession(req) {\n"
        "  return persist(req);\n"
        "}\n",
        encoding="utf-8",
    )
    traced = trace_call_chain(root, "loadSession", direction="down", max_hops=2)
    symbols = [path["symbols"] for path in traced["paths"]]
    assert ["loadSession", "writeSession"] in symbols

    bridged = trace_call_chain(root, "saveUser", direction="down", max_hops=2)
    bridge_edges = [
        item
        for path in bridged["paths"]
        for item in path["files"]
        if item["kind"] == "state_bridge"
    ]
    assert bridge_edges
    assert any("readUser" in path["symbols"] for path in bridged["paths"])


def test_multiline_js_function_body_produces_real_call_edges(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "handler.ts").write_text(
        "export function handler(req, res) {\n"
        "  const clean = sanitize(req.body);\n"
        "  return sink(clean);\n"
        "}\n",
        encoding="utf-8",
    )
    traced = trace_call_chain(root, "handler", direction="down", max_hops=2)
    assert traced["status"] == "ok"
    symbols = [path["symbols"] for path in traced["paths"]]
    assert ["handler", "sanitize"] in symbols
    assert ["handler", "sink"] in symbols

