"""Phase 1 unit & wiring tests: symbol_outline, WorkspaceCodeBrowser, ReadCoverageMemory.

Covers:
1. Language-generic symbol outline extraction (Python/TS/Go/C/YAML) + decorator
   binding + innermost enclosing symbol lookup.
2. WorkspaceCodeBrowser ``get_outline``, ``read_symbol`` (with disambiguation),
   and two-phase directory-bucketed import-scored ``find_callers``.
3. ReadCoverageMemory interval merging, truncation-safe line accounting,
   overlap skipping, and priority observation retention inside InteractiveAgentLoop.
4. Formal ToolRegistry registration (``research.code_get_outline`` /
   ``research.code_read_symbol``) and VulnGym batch ablation flags + code_identity.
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
from vulnagent.agent_runtime.research_tools import register_research_tools
from vulnagent.agent_runtime.tool_registry import ToolRegistry
from vulnagent.agent_runtime.working_memory import (
    ReadCoverageMemory,
    extract_delivered_read_range,
)
from vulnagent.benchmark.course_vulngym_batch import (
    CourseVulnGymBatchRunner,
    _build_parser,
)
from vulnagent.llm.base import BaseLLM, LLMResponse, LLMUsage
from vulnagent.research.code_browser import WorkspaceCodeBrowser
from vulnagent.research.symbol_outline import (
    extract_symbol_outline,
    extract_symbol_spans,
    find_enclosing_symbol,
)


class _ScriptedLLM(BaseLLM):
    """Deterministic fake LLM recording every prompt sent by InteractiveAgentLoop."""

    def __init__(self, responses: list[dict[str, Any]]) -> None:
        self._responses = list(responses)
        self.prompts: list[str] = []

    async def generate(self, prompt: str, **kwargs: Any) -> str:
        res = await self.generate_with_usage(prompt, **kwargs)
        return res.text

    async def generate_with_usage(self, prompt: str, **kwargs: Any) -> LLMResponse:
        self.prompts.append(prompt)
        payload = self._responses.pop(0) if self._responses else {"action": "finish", "answer": {}}
        return LLMResponse(
            text=json.dumps(payload, ensure_ascii=False),
            usage=LLMUsage(prompt_tokens=100, completion_tokens=50, total_tokens=150),
        )


def test_symbol_outline_python_nested_and_decorated_routes() -> None:
    src = [
        "from fastapi import APIRouter",
        "router = APIRouter()",
        "",
        "@router.post(",
        "    '/items'",
        ")",
        "@require_session",
        "async def create_item(payload: dict):",
        "    def inner_validate(x):",
        "        return bool(x)",
        "    return inner_validate(payload)",
        "",
        "class ItemService:",
        "    def run(self, data):",
        "        return data",
    ]
    spans = extract_symbol_spans("app/routes.py", src)
    by_name = {s.name: s for s in spans}

    assert "POST /items" in by_name
    assert by_name["POST /items"].kind == "route"
    # Route decorator must be linked to handler body end (line 11), not 1-line stub.
    assert by_name["POST /items"].start_line == 4
    assert by_name["POST /items"].end_line == 11

    fn = by_name["create_item"]
    assert fn.kind == "function"
    assert fn.start_line == 8
    assert fn.end_line == 11
    assert fn.decorator_start_line == 4

    method = by_name["run"]
    assert method.kind == "method"
    assert method.parent_name == "ItemService"

    outline = extract_symbol_outline("app/routes.py", src)
    # Line 10 is inside nested inner_validate -> must pick innermost, not outer create_item.
    inner = find_enclosing_symbol(outline, 10)
    assert inner is not None and inner["name"] == "inner_validate"
    # Line 5 is inside the decorator -> must resolve to create_item.
    from_dec = find_enclosing_symbol(outline, 5)
    assert from_dec is not None and from_dec["name"] == "create_item"


def test_symbol_outline_ts_go_c_yaml() -> None:
    ts_lines = [
        "class Controller {",
        "  @Post('/exec')",
        "  async runCmd(req: Request) {",
        "    return req.body;",
        "  }",
        "}",
    ]
    ts_spans = {s.name: s for s in extract_symbol_spans("src/ctrl.ts", ts_lines)}
    assert ts_spans["runCmd"].kind == "method"
    assert ts_spans["runCmd"].parent_name == "Controller"
    assert ts_spans["runCmd"].decorator_start_line == 2
    assert ts_spans["POST /exec"].end_line == 5

    go_lines = [
        "package api",
        "type Server struct {}",
        "func (s *Server) ServeItem(w int) {",
        "    _ = w",
        "}",
    ]
    go_spans = {s.name: s for s in extract_symbol_spans("pkg/srv.go", go_lines)}
    assert go_spans["Server"].kind == "class"
    # Receiver methods are 'method' under Tree-sitter Go AST and 'function' under regex fallback.
    assert go_spans["ServeItem"].kind in {"method", "function"}
    if go_spans["ServeItem"].kind == "method":
        assert go_spans["ServeItem"].parent_name == "Server"
    assert go_spans["ServeItem"].end_line == 5

    c_lines = [
        "static int helper_parse(const char *buf) {",
        "    if (!buf) return -1;",
        "    return 0;",
        "}",
    ]
    c_spans = {s.name: s for s in extract_symbol_spans("src/parser.c", c_lines)}
    assert "helper_parse" in c_spans
    assert c_spans["helper_parse"].end_line == 4
    assert "if" not in c_spans

    yml_lines = [
        "name: Release",
        "on: push",
        "jobs:",
        "  build:",
        "    runs-on: ubuntu-latest",
        "  publish:",
        "    runs-on: ubuntu-latest",
    ]
    yml_spans = {s.name: s for s in extract_symbol_spans(".github/workflows/rel.yml", yml_lines)}
    assert "job:build" in yml_spans
    assert "job:publish" in yml_spans


def test_code_browser_get_outline_and_read_symbol_disambiguation(tmp_path: Path) -> None:
    src_file = tmp_path / "pkg" / "service.py"
    src_file.parent.mkdir(parents=True)
    src_file.write_text(
        "@route.post('/a')\n"
        "def alpha():\n"
        "    return 1\n"
        "\n"
        "class WorkerA:\n"
        "    def execute(self):\n"
        "        return 'A'\n"
        "\n"
        "class WorkerB:\n"
        "    def execute(self):\n"
        "        return 'B'\n",
        encoding="utf-8",
    )
    wf = tmp_path / ".github" / "workflows" / "ci.yaml"
    wf.parent.mkdir(parents=True)
    wf.write_text("jobs:\n  test:\n    runs-on: ubuntu-latest\n", encoding="utf-8")

    browser = WorkspaceCodeBrowser(tmp_path)

    outline = browser.get_outline("pkg/service.py")
    assert outline["language"] == "python"
    assert outline["sha256"]
    names = [s["name"] for s in outline["symbols"]]
    assert "alpha" in names and "WorkerA" in names and "execute" in names

    # Dot-directory workflow outline works safely.
    wf_outline = browser.get_outline(".github/workflows/ci.yaml")
    assert "error" not in wf_outline
    assert any(s["name"] == "job:test" for s in wf_outline["symbols"])

    # Path escape is rejected.
    escaped = browser.get_outline("../outside.py")
    assert escaped.get("error")

    # read_symbol includes preceding decorator line.
    sym_alpha = browser.read_symbol("pkg/service.py", "alpha")
    assert sym_alpha["start_line"] == 1
    assert sym_alpha["symbol_start_line"] == 2
    assert "@route.post('/a')" in sym_alpha["content"]

    # Qualified Class.method disambiguates duplicate names.
    sym_b = browser.read_symbol("pkg/service.py", "WorkerB.execute")
    assert sym_b["parent_name"] == "WorkerB"
    assert "'B'" in sym_b["content"]

    # Unqualified duplicate reports match_count & other_matches and supports occurrence.
    sym_occ2 = browser.read_symbol("pkg/service.py", "execute", occurrence=2)
    assert sym_occ2["match_count"] == 2
    assert len(sym_occ2["other_matches"]) == 2
    assert "'B'" in sym_occ2["content"]

    # Missing symbol returns structured error + available_symbols hint.
    missing = browser.read_symbol("pkg/service.py", "does_not_exist")
    assert missing.get("error")
    assert "WorkerA.execute" in missing.get("available_symbols", [])


def test_find_callers_two_phase_bucket_and_import_scoring(tmp_path: Path) -> None:
    # Create 45 alphabetically earlier unrelated files calling apply().
    noise_dir = tmp_path / "aaa_unrelated"
    noise_dir.mkdir(parents=True)
    for idx in range(45):
        (noise_dir / f"mod_{idx:02d}.py").write_text(
            f"def noise_{idx}():\n    return helper.apply(1)\n",
            encoding="utf-8",
        )

    # Target definition + real importing caller in alphabetically late subsystem.
    target_dir = tmp_path / "zzz_core" / "sub"
    target_dir.mkdir(parents=True)
    (target_dir / "engine.py").write_text(
        "class Engine:\n    def apply(self, cmd):\n        return cmd\n",
        encoding="utf-8",
    )
    (target_dir / "handler.py").write_text(
        "from zzz_core.sub.engine import Engine\n"
        "@router.post('/run')\n"
        "def run_endpoint(cmd):\n"
        "    return Engine().apply(cmd)\n",
        encoding="utf-8",
    )

    browser = WorkspaceCodeBrowser(tmp_path)
    res = browser.find_callers(
        "apply",
        max_hits=10,
        def_file="zzz_core/sub/engine.py",
    )
    assert res["callers"]
    # Real importing caller must rank #1 instead of being dropped after 30 noise files.
    assert res["callers"][0]["file"] == "zzz_core/sub/handler.py"
    assert res["definitions"][0]["file"] == "zzz_core/sub/engine.py"


def test_read_coverage_memory_merge_truncation_and_overlap() -> None:
    mem = ReadCoverageMemory()
    mem.record_read("./pkg/core.py", 1, 80, total_lines=200)
    mem.record_read("pkg/core.py", 81, 140, total_lines=200)
    assert mem.intervals_for("pkg/core.py") == [(1, 140)]
    assert mem.overlap_ratio("pkg/core.py", 10, 100) == 1.0
    assert mem.overlap_ratio("pkg/core.py", 121, 160) == pytest.approx(0.5)
    assert mem.is_line_covered("pkg/core.py", 145, margin=5) is True
    assert mem.is_line_covered("pkg/core.py", 160, margin=5) is False
    assert "141-200" in mem.unread_hint("pkg/core.py")
    assert "pkg/core.py: 1-140/200" in mem.render_ledger()

    # Truncated tool output MUST only mark actually delivered numbered lines as read.
    delivered = extract_delivered_read_range({
        "tool": "code.read_lines",
        "file": ".github/workflows/ci.yml",
        "start_line": 1,
        "end_line": 120,
        "total_lines": 120,
        "truncated": True,
        "content": "1: name: ci\n2: on: push\n42:   run: echo hi\n... [content truncated]",
    })
    assert delivered == (".github/workflows/ci.yml", 1, 42, 120)


@pytest.mark.asyncio
async def test_interactive_loop_overlap_skip_and_priority_retention(tmp_path: Path) -> None:
    src = tmp_path / "pkg" / "director.py"
    src.parent.mkdir(parents=True)
    body = "\n".join(f"    x_{i} = {i}" for i in range(1, 35))
    src.write_text(f"def run_flow(user_input):\n{body}\n    return x_34\n", encoding="utf-8")

    browser = WorkspaceCodeBrowser(tmp_path)
    llm = _ScriptedLLM([
        # Turn 1: get_outline + read_symbol (reads lines 1-36 = whole file).
        {
            "action": "call_tool",
            "phase": "recon",
            "rationale": "inspect outline and target function",
            "tool_calls": [
                {"tool": "code.get_outline", "args": {"relpath": "pkg/director.py"}},
                {"tool": "code.read_symbol", "args": {"relpath": "pkg/director.py", "symbol": "run_flow"}},
            ],
        },
        # Turn 2: low-value list_files + empty search + overlapping read_lines tweak (2-35).
        {
            "action": "call_tool",
            "phase": "trace",
            "rationale": "attempt overlapping re-read and empty search",
            "tool_calls": [
                {"tool": "code.list_files", "args": {"glob_pattern": "*.py"}},
                {"tool": "code.search_text", "args": {"query": "nonexistent_symbol_xyz"}},
                {"tool": "code.read_lines", "args": {"relpath": "pkg/director.py", "start_line": 2, "end_line": 35}},
            ],
        },
        # Turn 3: finish cleanly.
        {
            "action": "finish",
            "phase": "synthesize",
            "rationale": "done",
            "answer": {"findings": []},
        },
    ])
    loop = InteractiveAgentLoop(
        llm,
        browser.as_async_tools(include_symbol_tools=True),
        tool_descriptions=browser.tool_descriptions(include_symbol_tools=True),
        config=InteractiveLoopConfig(max_turns=5, max_tool_calls_per_turn=4),
        worker_name="test_worker",
    )
    result = await loop.run(objective="Inspect director.py")

    assert result.stop_reason == "finished"
    assert result.telemetry["outline_tool_calls"] == 1
    assert result.telemetry["symbol_tool_calls"] == 1
    assert result.telemetry["overlap_skips"] == 1
    assert result.read_coverage["unique_files_read"] == 1
    # Turn 3 prompt must show READ CODE COVERAGE and still retain Turn 1's read_symbol payload.
    assert len(llm.prompts) == 3
    assert "READ CODE COVERAGE" in llm.prompts[2]
    assert "pkg/director.py: 1-36/36 EOF" in llm.prompts[2]
    assert "x_34 = 34" in llm.prompts[2]

    # Ablation check: disabling read coverage memory allows the overlapping read.
    llm_no_mem = _ScriptedLLM([
        {
            "action": "call_tool",
            "tool_calls": [
                {"tool": "code.read_lines", "args": {"relpath": "pkg/director.py", "start_line": 1, "end_line": 36}},
            ],
        },
        {
            "action": "call_tool",
            "tool_calls": [
                {"tool": "code.read_lines", "args": {"relpath": "pkg/director.py", "start_line": 2, "end_line": 35}},
            ],
        },
        {"action": "finish", "answer": {"findings": []}},
    ])
    loop_no_mem = InteractiveAgentLoop(
        llm_no_mem,
        browser.as_async_tools(include_symbol_tools=False),
        config=InteractiveLoopConfig(
            max_turns=4, enable_read_coverage_memory=False,
        ),
    )
    res_no_mem = await loop_no_mem.run(objective="Ablation test")
    assert res_no_mem.telemetry["overlap_skips"] == 0
    assert res_no_mem.tool_calls_executed == 2
    assert "code.get_outline" not in browser.as_async_tools(include_symbol_tools=False)


@pytest.mark.asyncio
async def test_research_tool_registry_exposes_symbol_tools(tmp_path: Path) -> None:
    sample = tmp_path / "mod.py"
    sample.write_text("def target_fn(x):\n    return x + 1\n", encoding="utf-8")

    reg = ToolRegistry()
    names = register_research_tools(reg)
    assert "research.code_get_outline" in names
    assert "research.code_read_symbol" in names

    out_outline = await reg.invoke("research.code_get_outline", str(tmp_path), "mod.py")
    assert "target_fn" in out_outline.text

    out_sym = await reg.invoke("research.code_read_symbol", str(tmp_path), "mod.py", "target_fn")
    assert "return x + 1" in out_sym.text


def test_vulngym_batch_ablation_cli_and_code_identity(tmp_path: Path) -> None:
    parser = _build_parser()
    defaults = parser.parse_args(["--vendor", str(tmp_path), "--out", str(tmp_path / "o")])
    assert defaults.enable_symbol_tools is True
    assert defaults.enable_read_memory is True

    ablated = parser.parse_args([
        "--vendor", str(tmp_path),
        "--out", str(tmp_path / "o"),
        "--no-symbol-tools",
        "--no-read-memory",
    ])
    assert ablated.enable_symbol_tools is False
    assert ablated.enable_read_memory is False

    # Verify _implementation_identity covers the new interactive runtime modules.
    vendor = tmp_path / "vendor"
    (vendor / "data").mkdir(parents=True)
    (vendor / "data" / "entries.jsonl").write_text("", encoding="utf-8")
    (vendor / "evaluate.py").write_text("", encoding="utf-8")
    runner = CourseVulnGymBatchRunner(
        vendor_dir=vendor,
        out_dir=tmp_path / "run",
        case_history_root=tmp_path / "hist",
        use_model=False,
    )
    identity = runner._implementation_identity()
    hashed_files = set(identity["files"].keys())
    assert "src/vulnagent/research/code_browser.py" in hashed_files
    assert "src/vulnagent/research/symbol_outline.py" in hashed_files
    assert "src/vulnagent/agent_runtime/interactive_loop.py" in hashed_files
    assert "src/vulnagent/agent_runtime/working_memory.py" in hashed_files
    assert "src/vulnagent/agent_runtime/fact_graph.py" in hashed_files
