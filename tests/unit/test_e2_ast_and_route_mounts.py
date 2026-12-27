"""Stage E2 tests: build-free hybrid AST (Python ast + Tree-sitter C/C++/Go),
FastAPI/Express parent-router mount & auth-guard inheritance, and function-level
resolve_callee Meet-in-the-Middle edges.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from vulnagent.agent_runtime.interactive_loop import (
    InteractiveAgentLoop,
    InteractiveLoopConfig,
)
from vulnagent.llm.base import BaseLLM, LLMResponse
from vulnagent.research.ast_index import (
    extract_python_ast_spans,
    extract_treesitter_spans,
    find_python_call_enclosing_symbol,
)
from vulnagent.research.code_browser import WorkspaceCodeBrowser
from vulnagent.research.symbol_outline import extract_symbol_spans


def test_python_ast_exact_spans_and_syntax_error_fallback() -> None:
    lines = [
        "from fastapi import APIRouter",
        "router = APIRouter()",
        "",
        "@router.post(",
        "    '/items/{item_id}'",
        ")",
        "async def update_item(item_id: str):",
        "    def inner():",
        "        return item_id",
        "    return inner()",
        "",
        "class Service:",
        "    def save(self, data):",
        "        return data",
    ]
    spans = extract_python_ast_spans(lines)
    assert spans is not None
    by_name = {(s.kind, s.name): s for s in spans}
    assert ("route", "POST /items/{item_id}") in by_name
    assert by_name[("route", "POST /items/{item_id}")].start_line == 4
    assert by_name[("route", "POST /items/{item_id}")].end_line == 10
    assert by_name[("function", "update_item")].decorator_start_line == 4
    assert by_name[("method", "save")].parent_name == "Service"

    # SyntaxError falls back cleanly to None (so symbol_outline regex handles it).
    assert extract_python_ast_spans(["def broken(:"]) is None


def test_treesitter_c_cpp_go_exact_spans() -> None:
    c_lines = [
        "/* multiline signature */",
        "static char *",
        "parse_header(",
        "    const char *buf,",
        "    size_t len",
        ") {",
        "    if (len == 0) return NULL;",
        "    return (char *)buf;",
        "}",
    ]
    c_spans = extract_treesitter_spans("src/parser.c", c_lines)
    assert c_spans is not None
    assert len(c_spans) == 1
    assert c_spans[0].name == "parse_header"
    assert c_spans[0].start_line == 2
    assert c_spans[0].end_line == 9
    assert c_spans[0].exported is False

    cpp_lines = [
        "class Decoder {",
        "public:",
        "    int decode(const char *p) {",
        "        return p ? 1 : 0;",
        "    }",
        "};",
    ]
    cpp_spans = extract_treesitter_spans("src/decoder.cpp", cpp_lines)
    assert cpp_spans is not None
    assert any(s.kind == "class" and s.name == "Decoder" for s in cpp_spans)
    assert any(s.kind == "method" and s.parent_name == "Decoder" and s.name == "decode" for s in cpp_spans)

    go_lines = [
        "package api",
        "type Server struct {}",
        "func (s *Server) HandleUpload(w int) {",
        "    _ = w",
        "}",
        "func Register(r Router) {",
        "    r.POST(\"/upload\", nil)",
        "}",
    ]
    go_spans = extract_symbol_spans("api/server.go", go_lines)
    assert any(s.kind == "class" and s.name == "Server" for s in go_spans)
    assert any(s.kind == "method" and s.parent_name == "Server" and s.name == "HandleUpload" for s in go_spans)
    assert any(s.kind == "route" for s in go_spans)


def test_fastapi_parent_router_mount_inherits_prefix_and_auth_guards(tmp_path: Path) -> None:
    (tmp_path / "routers").mkdir()
    (tmp_path / "routers" / "admin.py").write_text(
        "from fastapi import APIRouter\n"
        "router = APIRouter()\n"
        "\n"
        "@router.get('/stats')\n"
        "def get_stats():\n"
        "    return {'ok': True}\n"
        "\n"
        "@router.post('/reset')\n"
        "def reset_all():\n"
        "    return {'reset': True}\n"
        "\n"
        "@router.delete('/purge')\n"
        "def purge_all():\n"
        "    return {'purged': True}\n",
        encoding="utf-8",
    )
    (tmp_path / "main.py").write_text(
        "from fastapi import Depends, FastAPI\n"
        "from routers import admin\n"
        "app = FastAPI()\n"
        "app.include_router(\n"
        "    admin.router,\n"
        "    prefix='/api/v1/admin',\n"
        "    dependencies=[Depends(get_admin_user)],\n"
        ")\n",
        encoding="utf-8",
    )

    browser = WorkspaceCodeBrowser(tmp_path)
    mounts = browser.get_route_mount_tree()
    assert "routers/admin.py" in mounts
    info = mounts["routers/admin.py"]
    assert "/api/v1/admin" in info.prefixes
    assert "auth_middleware" in info.inherited_guards or "authz_permission" in info.inherited_guards

    entries = browser.list_entrypoints(kind="route")
    assert "/api/v1/admin/stats" in entries["entries_text"]
    assert "mounted_guards=" in entries["entries_text"]

    # Since all routes inherit parent admin auth, diff_sibling_routes emits 0 false-positive anomalies.
    diff = browser.diff_sibling_routes()
    assert diff["anomaly_count"] == 0


def test_express_parent_use_inherits_prefix_and_middleware(tmp_path: Path) -> None:
    (tmp_path / "routes").mkdir()
    (tmp_path / "routes" / "billing.ts").write_text(
        "import { Router } from 'express';\n"
        "const router = Router();\n"
        "router.get('/invoices', listInvoices);\n"
        "router.post('/refund', issueRefund);\n"
        "export default router;\n",
        encoding="utf-8",
    )
    (tmp_path / "app.ts").write_text(
        "import express from 'express';\n"
        "import billingRouter from './routes/billing';\n"
        "const app = express();\n"
        "app.use('/api/billing', requireAuth, billingRouter);\n",
        encoding="utf-8",
    )

    browser = WorkspaceCodeBrowser(tmp_path)
    mounts = browser.get_route_mount_tree()
    assert "routes/billing.ts" in mounts
    assert "/api/billing" in mounts["routes/billing.ts"].prefixes
    assert "auth_middleware" in mounts["routes/billing.ts"].inherited_guards

    entries = browser.list_entrypoints(kind="route")
    assert "/api/billing/invoices" in entries["entries_text"]
    assert "mounted_guards=auth_middleware" in entries["entries_text"]


@pytest.mark.asyncio
async def test_resolve_callee_auto_caller_symbol_creates_function_level_factgraph_edge(
    tmp_path: Path,
) -> None:
    (tmp_path / "api").mkdir()
    (tmp_path / "core").mkdir()
    (tmp_path / "api" / "routes.py").write_text(
        "from core.service import run_job\n"
        "\n"
        "def other_route():\n"
        "    # mention run_job only in comment\n"
        "    return 'ok'\n"
        "\n"
        "def submit_job(req):\n"
        "    return run_job(req.cmd)\n",
        encoding="utf-8",
    )
    (tmp_path / "core" / "service.py").write_text(
        "def run_job(cmd):\n"
        "    return cmd\n",
        encoding="utf-8",
    )

    # AST call-enclosing lookup ignores the comment in other_route and finds submit_job!
    py_lines = (tmp_path / "api" / "routes.py").read_text(encoding="utf-8").splitlines()
    found = find_python_call_enclosing_symbol(py_lines, "run_job")
    assert found == ("submit_job", 8)

    browser = WorkspaceCodeBrowser(tmp_path)
    resolved = browser.resolve_callee("api/routes.py", "run_job")
    assert resolved["caller_symbol"] == "submit_job"
    assert resolved["caller_line"] == 8

    class _StepLLM(BaseLLM):
        def __init__(self) -> None:
            self.turn = 0

        async def generate(self, prompt: str, **kwargs: Any) -> str:
            self.turn += 1
            if self.turn == 1:
                return json.dumps({
                    "action": "call_tool",
                    "tool_calls": [
                        {"tool": "code.resolve_callee", "args": {"relpath": "api/routes.py", "symbol": "run_job"}},
                    ],
                })
            return json.dumps({"action": "finish", "answer": {"ok": True}})

    loop = InteractiveAgentLoop(
        _StepLLM(),
        browser.as_async_tools(),
        config=InteractiveLoopConfig(max_turns=3, enable_auto_fact_grounding=True),
        worker_name="top_down_entry",
    )
    res = await loop.run(objective="Verify function-level callee edge")
    assert res.fact_graph.get("sym:api/routes.py:submit_job") is not None
    assert res.fact_graph.get("sym:core/service.py:run_job") is not None
    paths = res.fact_graph.find_call_paths(max_hops=2)
    assert ["sym:api/routes.py:submit_job", "sym:core/service.py:run_job"] in paths
