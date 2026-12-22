"""Offline regression tests for Stage 1 v7 universal fixes."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest

from vulnagent.benchmark.vulngym.interactive_adapter import (
    _rank_interactive_findings_for_top_k,
    _run_skeptic_review,
    _upgrade_degenerate_route_sinks,
)
from vulnagent.benchmark.vulngym.slice_first import (
    _parse_review_array,
    review_audit_bundle_with_llm,
)
from vulnagent.llm.base import LLMResponse, LLMUsage
from vulnagent.research.auth_matrix_analyzer import (
    AuthMatrixAnalyzer,
    locate_handler_critical_line,
)
from vulnagent.research.program_graph import build_program_graph
from vulnagent.research.skeptic_verifier import SkepticCandidate, SkepticVerifier


def test_go_receiver_handler_and_critical_line_resolution(tmp_path: Path) -> None:
    server_dir = tmp_path / "server"
    server_dir.mkdir()
    routes_go = server_dir / "routes.go"
    routes_go.write_text(
        "\n".join([
            "package server",
            "",
            "type Server struct{}",
            "",
            "func (s *Server) DeleteHandler(c Context) {",
            "    name := c.Param(\"name\")",
            "    if name == \"\" {",
            "        c.JSON(400, \"missing\")",
            "        return",
            "    }",
            "    os.Remove(name)",
            "}",
            "",
            "func (s *Server) Register(r Router, h Header) {",
            "    _ = h.Get(\"Content-Length\")",
            "    r.DELETE(\"/api/delete\", s.DeleteHandler)",
            "}",
        ]) + "\n",
        encoding="utf-8",
    )
    graph = build_program_graph(tmp_path)
    routes = graph.extract_routes()
    assert len(routes) == 1
    assert routes[0].path == "/api/delete"
    assert routes[0].handler_id.endswith("DeleteHandler")

    crit_file, crit_line = locate_handler_critical_line(
        tmp_path, "server/routes.go", 16, graph,
    )
    assert crit_file == "server/routes.go"
    assert crit_line == 11

    am = AuthMatrixAnalyzer(graph).analyze()
    assert len(am.gaps) == 1
    assert am.gaps[0].critical_file == "server/routes.go"
    assert am.gaps[0].critical_line == 11


def test_ts_inline_return_type_route_and_http_client_filter(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    server_ts = src / "server.ts"
    server_ts.write_text(
        "\n".join([
            "import express from 'express';",
            "export class App {",
            "  setup(app: any) {",
            "    app.delete('/mcp', async (req: express.Request, res: express.Response): Promise<void> => {",
            "      const sid = req.headers['mcp-session-id'];",
            "      if (!sid) {",
            "        res.status(400).json({ error: 'missing' });",
            "        return;",
            "      }",
            "      await this.removeSession(sid);",
            "      res.status(204).send();",
            "    });",
            "    this.client.patch('/credentials/1', payload);",
            "  }",
            "}",
        ]) + "\n",
        encoding="utf-8",
    )
    graph = build_program_graph(tmp_path)
    routes = graph.extract_routes()
    assert len(routes) == 1
    assert routes[0].method == "DELETE"
    assert routes[0].path == "/mcp"
    assert routes[0].handler == "<inline@4>"

    crit_file, crit_line = locate_handler_critical_line(
        tmp_path, "src/server.ts", 4, graph,
    )
    assert crit_file == "src/server.ts"
    assert crit_line == 10


def test_upgrade_degenerate_route_sinks_replaces_same_line_pair(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    server_ts = src / "server.ts"
    server_ts.write_text(
        "\n".join([
            "app.get('/health', (req, res) => {",
            "  const info = getMetrics();",
            "  res.json({ info });",
            "});",
        ]) + "\n",
        encoding="utf-8",
    )
    graph = build_program_graph(tmp_path)

    class _FakeBrowser:
        def read_lines(self, relpath: str, start_line: int = 1, end_line: int = 10) -> dict[str, Any]:
            lines = (tmp_path / relpath).read_text(encoding="utf-8").splitlines()
            body = "\n".join(f"{i}: {lines[i - 1]}" for i in range(max(1, start_line), min(len(lines), end_line) + 1))
            return {"content": body, "total_lines": len(lines)}

    validated = [{
        "entry_point": {"file": "src/server.ts", "line": 1},
        "critical_operation": {"file": "src/server.ts", "line": 1},
        "origin": "interactive_code_browser",
    }]
    seen = {("src/server.ts", 1, "src/server.ts", 1)}
    upgraded = _upgrade_degenerate_route_sinks(
        validated, seen, tmp_path, _FakeBrowser(), graph,
    )
    assert upgraded == 1
    assert validated[0]["entry_point"]["line"] == 1
    assert validated[0]["critical_operation"]["line"] == 3


def test_parse_review_array_recovers_truncated_json() -> None:
    truncated = (
        '[{"packet_id":"p1","vulnerable":true,"entry_file":"a.py","entry_line":10,'
        '"sink_file":"a.py","sink_line":25,"cwe":"CWE-862","confidence":0.8,"reason":"no auth"},'
        '{"packet_id":"p2","vulnerable":true,"entry_file":"b.py","entry_line":5,'
        '"sink_file":"b.py","sink_line":18,"cwe":"CWE-863","confidence":0.7,"reason":"no owner"},'
        '{"packet_id":"p3","vulnerable":true,"entry_file":"c.py","entry_li'
    )
    recovered = _parse_review_array(truncated)
    assert recovered is not None
    assert [item["packet_id"] for item in recovered] == ["p1", "p2"]


def test_rank_top5_caps_same_file_pair_to_promote_diverse_primary() -> None:
    def _mk(ep_f: str, ep_l: int, co_f: str, co_l: int) -> dict[str, Any]:
        return {
            "origin": "interactive_code_browser",
            "entry_point": {"file": ep_f, "line": ep_l},
            "critical_operation": {"file": co_f, "line": co_l},
        }

    validated = [
        _mk("a.py", 10, "a.py", 20),
        _mk("a.py", 30, "a.py", 40),
        _mk("a.py", 50, "a.py", 60),
        _mk("a.py", 70, "a.py", 80),
        _mk("a.py", 90, "a.py", 100),
        _mk("b.py", 12, "c.py", 44),
    ]
    ranked = _rank_interactive_findings_for_top_k(validated)
    top5_pairs = [
        (item["entry_point"]["file"], item["critical_operation"]["file"])
        for item in ranked[:5]
    ]
    assert ("b.py", "c.py") in top5_pairs


def test_fast_skeptic_disables_escalation_and_guards_short_retry_window() -> None:
    calls: list[str] = []

    class _FastLLM:
        model = "deepseek-v4-flash"

        async def generate_with_usage(self, prompt: str, **kwargs: Any) -> LLMResponse:
            calls.append("fast")
            return LLMResponse(
                text='{"verdict":"supported","source_to_sink_linked":{"value":true,"evidence":"ok"},'
                     '"blocking_guard_verified":{"value":false,"guard_function":"","evidence_line":0},'
                     '"cwe_semantics_match":{"value":true,"reason":"ok"},'
                     '"refutation_kind":"none","evidence_file":"a.py","evidence_line":1,"evidence_quote":"x"}',
                usage=LLMUsage(prompt_tokens=10, completion_tokens=10, total_tokens=20),
            )

    class _SlowEscalationLLM:
        model = "deepseek-v4.1-flash"

        async def generate_with_usage(self, prompt: str, **kwargs: Any) -> LLMResponse:
            calls.append("escalation")
            raise AssertionError("escalation_llm must not run in fast probe-free Skeptic")

    records = [{
        "key": ("a.py", 1, "b.py", 2),
        "note": "missing guard auth conflict",
        "l3_guard_context": "conflict",
    }]
    timings: dict[str, float] = {}
    _, telemetry, _, _ = asyncio.run(_run_skeptic_review(
        records,
        None,
        llm=_FastLLM(),
        llm_secondary=None,
        escalation_llm=_SlowEscalationLLM(),
        enable_skeptic=True,
        skeptic_top_k=5,
        task_scope_prefix=None,
        phase_timings=timings,
    ))
    assert calls == ["fast"]
    assert telemetry["model_routing"]["escalation_model"] == ""
    assert telemetry["supported"] == 1
