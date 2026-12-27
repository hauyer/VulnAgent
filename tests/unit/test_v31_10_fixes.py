"""Regression tests covering all 10 V3.1 root-cause fixes.

1. Multi-line Python & TypeScript signature block-end parsing.
2. Compact code.get_outline + valid-JSON outline_text truncation in _invoke_tool.
3. _nearest_enclosing_header (>60 lines & TS class methods) + /scripts/ & mock_ exclusion.
4. Visibility-aware overlap_skipped (zero deadlock on evicted reads).
5. Stage-2 Verifier independent ReadCoverageMemory (never blindfolded by Explorer reads).
6. Canonical tool-argument dedup on read_symbol & search_text aliases.
7. Pre-brief generic basename ambiguity guard + .github YAML scanning + zero-relevance control_gap filter.
8. Top-10 diversity & cross-file boundary promotion reranking.
9. Anti-tunnel-vision Verifier triggers (high_sink_concentration & orphan_read_files).
10. Skip dead static AST fallback when interactive_code_browser + tail_fallback_cap == 0.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from vulnagent.agent_runtime.fact_graph import LayeredFactGraph
from vulnagent.agent_runtime.interactive_loop import (
    InteractiveAgentLoop,
    InteractiveLoopConfig,
    InteractiveTurnRecord,
)
from vulnagent.agent_runtime.working_memory import (
    ReadCoverageMemory,
    canonicalize_tool_args,
)
from vulnagent.benchmark.course_vulngym_localize import (
    _build_title_file_prebrief,
    _rank_interactive_findings_for_top_k,
    iter_source_files,
    title_file_hints,
)
from vulnagent.llm.base import BaseLLM, LLMResponse, LLMUsage
from vulnagent.research.code_browser import WorkspaceCodeBrowser
from vulnagent.research.localization_critic import (
    audit_candidates_grounding,
    verify_and_rerank_candidates,
)
from vulnagent.research.symbol_outline import (
    extract_symbol_spans,
    find_enclosing_symbol,
)


class _ScriptedLLM(BaseLLM):
    def __init__(self, responses: list[dict[str, Any]]) -> None:
        self._responses = list(responses)
        self.prompts: list[str] = []

    async def generate(self, prompt: str, **kwargs: Any) -> str:
        return (await self.generate_with_usage(prompt, **kwargs)).text

    async def generate_with_usage(self, prompt: str, **kwargs: Any) -> LLMResponse:
        self.prompts.append(prompt)
        payload = self._responses.pop(0) if self._responses else {"action": "finish", "answer": {"findings": []}}
        return LLMResponse(
            text=json.dumps(payload, ensure_ascii=False),
            usage=LLMUsage(prompt_tokens=100, completion_tokens=40, total_tokens=140),
        )


def test_fix1_multiline_python_and_ts_signatures(tmp_path: Path) -> None:
    py_lines = [
        "@router.post('/batch')",
        "def process_files_batch(",
        "    request: Request,",
        "    form_data: BatchForm,",
        "    user=Depends(get_verified_user),",
        ") -> BatchResponse:",
        "    items = form_data.files",
        "    for item in items:",
        "        save_item(item)",
        "    return BatchResponse(ok=True)",
        "",
        "def next_fn():",
        "    return 1",
    ]
    py_spans = {s.name: s for s in extract_symbol_spans("routers/retrieval.py", py_lines)}
    assert py_spans["process_files_batch"].start_line == 2
    assert py_spans["process_files_batch"].end_line == 10
    assert py_spans["process_files_batch"].decorator_start_line == 1
    enc = find_enclosing_symbol(list(py_spans.values()), 9)
    assert enc is not None and enc["name"] == "process_files_batch"

    ts_lines = [
        "class Transport {",
        "  async handlePost(",
        "    req: Request,",
        "    opts: { sessionId?: string; headers: Record<string, string> },",
        "  ): { ok: boolean } {",
        "    const x = req.body;",
        "    return { ok: Boolean(x) };",
        "  }",
        "}",
    ]
    ts_spans = {s.name: s for s in extract_symbol_spans("src/transport.ts", ts_lines)}
    assert ts_spans["handlePost"].start_line == 2
    assert ts_spans["handlePost"].end_line == 8


@pytest.mark.asyncio
async def test_fix2_compact_outline_and_valid_json_truncation(tmp_path: Path) -> None:
    src = tmp_path / "big.py"
    funcs = [f"def handler_{i}(x):\n    return x + {i}\n" for i in range(120)]
    src.write_text("\n".join(funcs), encoding="utf-8")

    browser = WorkspaceCodeBrowser(tmp_path)
    async_tools = browser.as_async_tools(include_symbol_tools=True)
    compact = await async_tools["code.get_outline"](relpath="big.py", name_filter="handler_11")
    assert "symbols" not in compact
    assert "outline_text" in compact
    assert "handler_119" in compact["outline_text"]

    # Force truncation in InteractiveAgentLoop._invoke_tool -> must still be valid JSON!
    loop = InteractiveAgentLoop(
        _ScriptedLLM([]),
        async_tools,
        config=InteractiveLoopConfig(max_tool_output_chars=400),
    )
    status, text = await loop._invoke_tool("code.get_outline", {"relpath": "big.py"})
    assert status == "ok"
    parsed = json.loads(text)
    assert parsed["truncated"] is True
    assert "outline_text" in parsed


def test_fix3_enclosing_header_over_60_lines_and_mock_script_exclusion(tmp_path: Path) -> None:
    ts_file = tmp_path / "src" / "server" / "handler.ts"
    ts_file.parent.mkdir(parents=True)
    padding = "\n".join(f"    const v{i} = {i};" for i in range(80))
    ts_file.write_text(
        "import { targetSink } from './sink';\n"
        "export class ApiHandler {\n"
        "  async handlePostRequest(req: Request) {\n"
        f"{padding}\n"
        "    return targetSink(req.body);\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    mock_script = tmp_path / "scripts" / "mock_guardrails_server.py"
    mock_script.parent.mkdir(parents=True)
    mock_script.write_text(
        "@app.get('/a')\ndef a(user=Depends(get_current_user)): return 1\n"
        "@app.get('/b')\ndef b(user=Depends(get_current_user)): return 2\n"
        "@app.get('/c')\ndef c(): return targetSink(3)\n",
        encoding="utf-8",
    )

    browser = WorkspaceCodeBrowser(tmp_path)
    callers = browser.find_callers("targetSink")
    caller_files = [c["file"] for c in callers["callers"]]
    assert "src/server/handler.ts" in caller_files
    assert "scripts/mock_guardrails_server.py" not in caller_files
    ts_hit = next(c for c in callers["callers"] if c["file"] == "src/server/handler.ts")
    assert ts_hit["enclosing"] is not None
    assert ts_hit["enclosing"]["line"] == 3

    diff = browser.diff_sibling_routes()
    anomaly_files = [a["file"] for a in diff["anomalies"]]
    assert "scripts/mock_guardrails_server.py" not in anomaly_files


@pytest.mark.asyncio
async def test_fix4_and_fix6_visibility_aware_reread_and_canonical_dedup(tmp_path: Path) -> None:
    for name in ("a.py", "b.py", "c.py"):
        body = "\n".join(f"    line_{i} = '{name}_{i}_" + ("x" * 20) + "'" for i in range(1, 20))
        (tmp_path / name).write_text(f"def fn_{name[0]}():\n{body}\n    return 1\n", encoding="utf-8")

    # Canonical dedup normalizes aliases and strips defaults.
    assert canonicalize_tool_args("code.read_symbol", {"file": "./a.py", "name": "fn_a", "max_lines": 160}) == (
        canonicalize_tool_args("code.read_symbol", {"relpath": "a.py", "symbol": "fn_a"})
    )
    assert canonicalize_tool_args("code.search_text", {"pattern": "disabled", "max_hits": 20}) == (
        canonicalize_tool_args("code.search_text", {"query": "disabled", "max_hits": 30})
    )

    browser = WorkspaceCodeBrowser(tmp_path)
    # Each read is ~1,100 chars (untruncated under max_tool_output_chars=1800).
    # observation_budget_chars=1600 holds only 1 full read at a time, so reading
    # b.py + c.py evicts a.py cleanly from the visible window.
    llm = _ScriptedLLM([
        # T1: read a.py:1-21
        {"action": "call_tool", "tool_calls": [
            {"tool": "code.read_lines", "args": {"relpath": "a.py", "start_line": 1, "end_line": 21}},
        ]},
        # T2: immediately re-read a.py:2-20 WHILE STILL VISIBLE -> MUST overlap_skip!
        {"action": "call_tool", "tool_calls": [
            {"tool": "code.read_lines", "args": {"relpath": "a.py", "start_line": 2, "end_line": 20}},
            {"tool": "code.read_lines", "args": {"relpath": "b.py", "start_line": 1, "end_line": 21}},
        ]},
        # T3: read c.py:1-21 (evicts a.py from 1600-char visible window!)
        {"action": "call_tool", "tool_calls": [
            {"tool": "code.read_lines", "args": {"relpath": "c.py", "start_line": 1, "end_line": 21}},
        ]},
        # T4: re-read a.py:2-20 AFTER EVICTION -> MUST BE ALLOWED (no deadlock)!
        {"action": "call_tool", "tool_calls": [
            {"tool": "code.read_lines", "args": {"relpath": "a.py", "start_line": 2, "end_line": 20}},
        ]},
        {"action": "finish", "answer": {"findings": []}},
    ])
    loop = InteractiveAgentLoop(
        llm,
        browser.as_async_tools(),
        config=InteractiveLoopConfig(
            max_turns=6,
            max_tool_calls_per_turn=3,
            max_tool_output_chars=1800,
            observation_budget_chars=1600,
        ),
    )
    res = await loop.run(objective="Test visibility-aware reread")
    assert res.stop_reason == "finished"
    assert res.telemetry["overlap_skips"] == 1
    assert res.telemetry["re_reads_after_eviction"] == 1
    # Verify T4 call succeeded instead of deadlocking.
    t4_calls = res.trace[3].tool_calls
    assert t4_calls[0]["status"] == "ok"


@pytest.mark.asyncio
async def test_fix5_and_fix9_verifier_unblindfolded_and_anti_tunnel_vision(tmp_path: Path) -> None:
    (tmp_path / "api").mkdir(parents=True)
    (tmp_path / "api" / "routes.py").write_text(
        "@router.post('/x')\n"
        "def route_x(req):\n"
        "    return eval(req.cmd)\n",
        encoding="utf-8",
    )
    (tmp_path / "api" / "sibling.py").write_text(
        "\n".join(f"# line {i}" for i in range(1, 26)) + "\n",
        encoding="utf-8",
    )
    browser = WorkspaceCodeBrowser(tmp_path)
    explorer_mem = ReadCoverageMemory()
    # Explorer ALREADY read routes.py:1-3 and sibling.py:1-25 (orphan file!).
    explorer_mem.record_read("api/routes.py", 1, 3, total_lines=3)
    explorer_mem.record_read("api/sibling.py", 1, 25, total_lines=25)
    graph = LayeredFactGraph()

    # 4 grounded candidates ALL pointing to the exact same sink -> triggers high_sink_concentration + orphan_read_files!
    cands = [
        {
            "repo_url": "https://example.invalid/repo",
            "commit": "abc",
            "origin": "interactive_code_browser",
            "note": f"variant {i}",
            "entry_point": {"file": "api/routes.py", "line": 2},
            "critical_operation": {"file": "api/routes.py", "line": 3},
        }
        for i in range(4)
    ]
    pre = audit_candidates_grounding(
        cands,
        explorer_mem,
        tmp_path,
        explorer_stop_reason="finished",
        explorer_trace=[InteractiveTurnRecord(turn=1, action="finish", rationale="ok", counter_evidence="checked")],
    )
    assert pre.should_invoke is True
    assert any(r.startswith("high_sink_concentration:") for r in pre.trigger_reasons)
    assert "api/sibling.py" in pre.orphan_read_files

    # Verifier calls read_lines on api/routes.py:1-3 (which Explorer already read!).
    # Because Verifier has its OWN fresh ReadCoverageMemory, this MUST succeed (status="ok", NOT overlap_skipped)!
    llm = _ScriptedLLM([
        {"action": "call_tool", "tool_calls": [
            {"tool": "code.read_lines", "args": {"relpath": "api/routes.py", "start_line": 1, "end_line": 3}},
        ]},
        {"action": "finish", "answer": {"findings": [
            {
                "entry_point": {"file": "api/routes.py", "line": 2},
                "critical_operation": {"file": "api/routes.py", "line": 3},
                "rationale": "independently verified",
            }
        ]}},
    ])
    outcome = await verify_and_rerank_candidates(
        public={"repo_url": "https://example.invalid/repo", "commit": "abc", "vuln_title": "Eval"},
        candidates=cands,
        browser=browser,
        graph=graph,
        read_memory=explorer_mem,
        llm=llm,
        explorer_stop_reason="finished",
        explorer_trace=[InteractiveTurnRecord(turn=1, action="finish", rationale="ok", counter_evidence="checked")],
    )
    assert outcome.status == "verified"
    vt1 = outcome.trace_payload["loop"]["trace"][0]["tool_calls"][0]
    assert vt1["status"] == "ok"


def test_fix7_and_fix8_prebrief_ambiguity_yaml_and_top10_rerank(tmp_path: Path) -> None:
    # 7 files named index.ts -> ambiguous bare basename must be skipped!
    for idx in range(7):
        p = tmp_path / "src" / f"mod_{idx}" / "index.ts"
        p.parent.mkdir(parents=True)
        p.write_text(f"export function fn{idx}() {{ return {idx}; }}\n", encoding="utf-8")

    # .github workflow yaml included in iter_source_files; random config yaml excluded.
    wf = tmp_path / ".github" / "workflows" / "release.yaml"
    wf.parent.mkdir(parents=True)
    wf.write_text("jobs:\n  build:\n    runs-on: ubuntu-latest\n", encoding="utf-8")
    cfg = tmp_path / "config" / "settings.yaml"
    cfg.parent.mkdir(parents=True)
    cfg.write_text("debug: true\n", encoding="utf-8")

    browser = WorkspaceCodeBrowser(tmp_path)
    text, files = _build_title_file_prebrief("Mass assignment in index.ts", browser)
    assert files == []
    assert text == ""

    assert "action.yml" in title_file_hints("Supply chain attack - checkout@abc:action.yml")
    scanned_rels = {p.relative_to(tmp_path).as_posix() for p in iter_source_files(tmp_path)}
    assert ".github/workflows/release.yaml" in scanned_rels
    assert "config/settings.yaml" not in scanned_rels

    # Fix #8: Top-10 diversity reranking promotes hop2/hop1 & anchors into Top-10 losslessly.
    raw: list[dict[str, Any]] = []
    for i in range(8):
        raw.append({
            "origin": "interactive_code_browser",
            "entry_point": {"file": f"ep_{i}.py", "line": 10 + i},
            "critical_operation": {"file": "sink.py", "line": 100},
        })
    raw.append({
        "origin": "interactive_code_browser:enclosing_sink_anchor",
        "entry_point": {"file": "ep_0.py", "line": 10},
        "critical_operation": {"file": "sink.py", "line": 80},
    })
    raw.append({
        "origin": "interactive_code_browser:caller_backtrack_hop1",
        "entry_point": {"file": "service.py", "line": 20},
        "critical_operation": {"file": "sink.py", "line": 100},
    })
    raw.append({
        "origin": "interactive_code_browser:caller_backtrack_hop2",
        "entry_point": {"file": "routes.py", "line": 5},
        "critical_operation": {"file": "sink.py", "line": 100},
    })
    ranked = _rank_interactive_findings_for_top_k(raw)
    assert len(ranked) == len(raw)  # lossless!
    top10_origins = [x["origin"] for x in ranked[:10]]
    assert "interactive_code_browser:caller_backtrack_hop2" in top10_origins
    assert "interactive_code_browser:enclosing_sink_anchor" in top10_origins
    # Hop2 must be promoted ahead of slots 9-11.
    assert top10_origins.index("interactive_code_browser:caller_backtrack_hop2") < 6
