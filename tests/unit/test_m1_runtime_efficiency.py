"""Milestone M1 unit tests: prefix-stable KV-cache layout, budgets, thread safety, hygiene."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

from vulnagent.agent_runtime.fact_graph import FactKind, FactNode, LayeredFactGraph
from vulnagent.agent_runtime.interactive_loop import (
    InteractiveAgentLoop,
    InteractiveLoopConfig,
)
from vulnagent.agent_runtime.working_memory import (
    ReadCoverageMemory,
    format_prioritized_observations_with_visible,
)
from vulnagent.llm.base import BaseLLM, LLMResponse, LLMUsage
from vulnagent.llm.budget import BudgetedLLM, RunBudget
from vulnagent.research.code_browser import (
    WorkspaceCodeBrowser,
    is_example_path,
    is_test_path,
)
from vulnagent.research.symbol_outline import (
    extract_symbol_outline,
    find_enclosing_symbol,
)


class _RecordingLLM(BaseLLM):
    provider = "fake-m1"

    def __init__(
        self,
        responses: list[str],
        *,
        usages: list[LLMUsage] | None = None,
        delay_seconds: float = 0.0,
    ) -> None:
        self.responses = list(responses)
        self.usages = list(usages or [])
        self.delay_seconds = delay_seconds
        self.prompts: list[str] = []
        self.calls = 0

    async def generate(self, prompt: str, system_prompt: str = "", **kwargs: Any) -> str:
        return (await self.generate_with_usage(prompt, system_prompt=system_prompt, **kwargs)).text

    async def generate_with_usage(
        self, prompt: str, system_prompt: str = "", **kwargs: Any,
    ) -> LLMResponse:
        if self.delay_seconds > 0:
            await asyncio.sleep(self.delay_seconds)
        self.prompts.append(prompt)
        idx = min(self.calls, len(self.responses) - 1)
        usage = (
            self.usages[min(self.calls, len(self.usages) - 1)]
            if self.usages
            else LLMUsage(
                prompt_tokens=1000,
                cached_prompt_tokens=600 if self.calls > 0 else 0,
                completion_tokens=100,
                total_tokens=1100,
                cost=0.0005,
                currency="USD",
                cost_is_estimate=True,
            )
        )
        self.calls += 1
        return LLMResponse(text=self.responses[idx], usage=usage)


def test_prefix_stable_3zone_prompt_preserves_byte_prefix_across_turns(tmp_path: Path) -> None:
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "a.py").write_text("def alpha():\n    return 1\n", encoding="utf-8")
    (tmp_path / "pkg" / "b.py").write_text("def beta():\n    return 2\n", encoding="utf-8")
    browser = WorkspaceCodeBrowser(tmp_path)

    llm = _RecordingLLM([
        json.dumps({
            "action": "call_tool",
            "rationale": "read a.py",
            "facts": [{"fact_id": "f1", "kind": "code_location", "title": "pkg/a.py:1"}],
            "tool_calls": [
                {"tool": "code.read_lines", "args": {"relpath": "pkg/a.py", "start_line": 1, "end_line": 2}},
            ],
        }),
        json.dumps({
            "action": "call_tool",
            "rationale": "read b.py",
            "facts": [{"fact_id": "f2", "kind": "code_location", "title": "pkg/b.py:1"}],
            "tool_calls": [
                {"tool": "code.read_lines", "args": {"relpath": "pkg/b.py", "start_line": 1, "end_line": 2}},
            ],
        }),
        json.dumps({
            "action": "finish",
            "rationale": "done",
            "answer": {"ok": True},
        }),
    ])

    loop = InteractiveAgentLoop(
        llm,
        browser.as_async_tools(),
        tool_descriptions=browser.tool_descriptions(),
        config=InteractiveLoopConfig(max_turns=6, prefix_stable_prompt=True),
        worker_name="m1_test",
    )
    res = asyncio.run(
        loop.run(
            objective="Inspect alpha and beta functions.",
            initial_context="STATIC INITIAL CONTEXT BLOCK",
        )
    )
    assert res.stop_reason == "finished"
    assert len(llm.prompts) == 3

    p1, p2, p3 = llm.prompts
    # Zone 1 (OBJECTIVE + INITIAL CONTEXT) must start at byte 0 on every turn!
    zone1 = "OBJECTIVE:\nInspect alpha and beta functions.\n\nINITIAL CONTEXT:\nSTATIC INITIAL CONTEXT BLOCK"
    assert p1.startswith(zone1)
    assert p2.startswith(zone1)
    assert p3.startswith(zone1)
    # TURN marker must sit in Zone 3 (tail), never busting Zone 1 at byte 0.
    assert not p1.startswith("TURN ")
    assert p1.rstrip().endswith("TURN 1/6")
    assert p2.rstrip().endswith("TURN 2/6")
    assert p3.rstrip().endswith("TURN 3/6")

    # Zone 2 (Append-Only Observations): everything up to the end of Turn 1's
    # observation inside p2 MUST be a byte-for-byte prefix of p3!
    marker_after_obs = "\n\n[LAYER-1 FACT INDEX]"
    p2_obs_prefix = p2.split(marker_after_obs, 1)[0]
    assert "RECENT TOOL OBSERVATIONS:\n" in p2_obs_prefix
    assert p3.startswith(p2_obs_prefix), "Turn 3 prompt mutated Zone-2 prefix from Turn 2!"

    # Telemetry reports cache hit ratio and token/cost totals.
    assert res.telemetry["prefix_stable_prompt"] is True
    assert res.telemetry["prompt_tokens"] == 3000
    assert res.telemetry["cached_prompt_tokens"] == 1200
    assert res.telemetry["cache_hit_ratio"] == 0.4
    assert res.telemetry["total_cost"] == 0.0015


def test_fact_graph_append_only_brief_preserves_prefix_order() -> None:
    g = LayeredFactGraph()
    g.upsert_node(FactNode(fact_id="target:1", kind=FactKind.TARGET.value, title="T"))
    g.upsert_node(FactNode(fact_id="loc:1", kind=FactKind.CODE_LOCATION.value, title="a.py:1"))
    b1 = g.render_compact_brief(append_only=True)
    g.upsert_node(FactNode(fact_id="loc:2", kind=FactKind.CODE_LOCATION.value, title="b.py:2"))
    b2 = g.render_compact_brief(append_only=True)
    # In append_only mode, loc:1 stays BEFORE loc:2 (insertion order, not recency reversed).
    assert b1.index("loc:1") < len(b1)
    assert b2.index("loc:1") < b2.index("loc:2")


def test_soft_token_budget_and_deadline_trigger_graceful_convergence(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    browser = WorkspaceCodeBrowser(tmp_path)

    # 1. Soft max_tokens_budget triggers forced final turn instead of continuing.
    llm_tok = _RecordingLLM(
        [
            json.dumps({
                "action": "call_tool",
                "rationale": "read a.py",
                "tool_calls": [{"tool": "code.read_lines", "args": {"relpath": "a.py", "start_line": 1, "end_line": 1}}],
            }),
            json.dumps({
                "action": "finish",
                "rationale": "budget converged",
                "answer": {"converged": "token_budget"},
            }),
        ],
        usages=[
            LLMUsage(prompt_tokens=400, completion_tokens=100, total_tokens=500),
            LLMUsage(prompt_tokens=450, completion_tokens=50, total_tokens=500),
        ],
    )
    loop_tok = InteractiveAgentLoop(
        llm_tok,
        browser.as_async_tools(),
        config=InteractiveLoopConfig(max_turns=6, max_tokens_budget=450),
    )
    res_tok = asyncio.run(loop_tok.run(objective="Check a.py"))
    assert res_tok.stop_reason == "budget_stop_loss"
    assert res_tok.final_answer == {"converged": "token_budget"}
    assert llm_tok.calls == 2

    # 2. Soft max_wall_seconds triggers deadline_stop_loss gracefully.
    llm_time = _RecordingLLM(
        [
            json.dumps({
                "action": "call_tool",
                "rationale": "read a.py",
                "tool_calls": [{"tool": "code.read_lines", "args": {"relpath": "a.py", "start_line": 1, "end_line": 1}}],
            }),
            json.dumps({
                "action": "finish",
                "rationale": "deadline converged",
                "answer": {"converged": "deadline"},
            }),
        ],
        delay_seconds=0.04,
    )
    loop_time = InteractiveAgentLoop(
        llm_time,
        browser.as_async_tools(),
        config=InteractiveLoopConfig(max_turns=6, max_wall_seconds=0.03),
    )
    res_time = asyncio.run(loop_time.run(objective="Check a.py"))
    assert res_time.stop_reason == "deadline_stop_loss"
    assert res_time.final_answer == {"converged": "deadline"}


def test_hard_budgeted_llm_exhaustion_stops_without_crash_or_retries(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    browser = WorkspaceCodeBrowser(tmp_path)

    raw_llm = _RecordingLLM([
        json.dumps({
            "action": "call_tool",
            "rationale": "step 1",
            "tool_calls": [{"tool": "code.read_lines", "args": {"relpath": "a.py", "start_line": 1, "end_line": 1}}],
        }),
        json.dumps({
            "action": "call_tool",
            "rationale": "step 2",
            "tool_calls": [{"tool": "code.list_files", "args": {"glob_pattern": "*.py"}}],
        }),
    ])
    budgeted = BudgetedLLM(raw_llm, RunBudget(run_id="r1", agent_name="worker", max_calls=1))
    loop = InteractiveAgentLoop(
        budgeted,
        browser.as_async_tools(),
        config=InteractiveLoopConfig(max_turns=5, max_json_retries=2),
    )
    res = asyncio.run(loop.run(objective="Audit a.py"))
    assert res.stop_reason == "budget_stop_loss"
    assert raw_llm.calls == 1
    assert any("BudgetExhaustedError" in err for err in res.model_errors)


def test_code_browser_async_to_thread_hygiene_and_yaml_outline(tmp_path: Path) -> None:
    (tmp_path / "pkg" / "core").mkdir(parents=True)
    (tmp_path / "pkg" / "api").mkdir(parents=True)
    (tmp_path / "pkg" / "data").mkdir(parents=True)
    (tmp_path / "examples").mkdir(parents=True)
    (tmp_path / ".github" / "workflows").mkdir(parents=True)

    (tmp_path / "pkg" / "core" / "worker.py").write_text(
        "def run_dangerous(x):\n    return x\n", encoding="utf-8",
    )
    (tmp_path / "pkg" / "data" / "credit_test.py").write_text(
        "from pkg.core.worker import run_dangerous\ndef test_x():\n    run_dangerous(1)\n",
        encoding="utf-8",
    )
    (tmp_path / "examples" / "demo.py").write_text(
        "from pkg.core.worker import run_dangerous\ndef demo():\n    run_dangerous(2)\n",
        encoding="utf-8",
    )
    (tmp_path / "pkg" / "api" / "routes.py").write_text(
        "from pkg.core.worker import run_dangerous\ndef handle(v):\n    return run_dangerous(v)\n",
        encoding="utf-8",
    )
    wf_lines = [
        "name: Release",
        "on:",
        "  workflow_call:",
        "    inputs:",
        "      ref:",
        "        required: true",
        "jobs:",
        "    publish:",
        "        runs-on: ubuntu-latest",
        "        steps:",
        "            - name: Checkout code",
        "              uses: actions/checkout@deadbeef",
        "            - name: Build binary",
        "              run: make build",
    ]
    (tmp_path / ".github" / "workflows" / "release.yaml").write_text(
        "\n".join(wf_lines) + "\n", encoding="utf-8",
    )

    assert is_test_path("pkg/data/credit_test.py") is True
    assert is_test_path("pkg/service/handler_test.go") is True
    assert is_test_path("pkg/api/test_routes.py") is True
    assert is_test_path("pkg/api/contest_handler.py") is False
    assert is_example_path("examples/demo.py") is True
    assert is_example_path("src/examples/server/app.ts") is True
    assert is_example_path("pkg/api/routes.py") is False

    browser = WorkspaceCodeBrowser(tmp_path)
    idx = browser.warm_file_index()
    assert isinstance(idx, tuple)

    tools = browser.as_async_tools()

    async def _concurrent_probe() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
        return await asyncio.gather(
            tools["code.find_callers"](symbol="run_dangerous", def_file="pkg/core/worker.py"),
            tools["code.search_text"](query="run_dangerous"),
            tools["code.get_outline"](relpath=".github/workflows/release.yaml"),
        )

    callers_res, search_res, outline_res = asyncio.run(_concurrent_probe())
    caller_files = [c["file"] for c in callers_res["callers"]]
    assert "pkg/data/credit_test.py" not in caller_files
    assert caller_files[0] == "pkg/api/routes.py"
    if "examples/demo.py" in caller_files:
        assert caller_files.index("pkg/api/routes.py") < caller_files.index("examples/demo.py")

    search_files = {h["file"] for h in search_res["hits"]}
    assert "pkg/data/credit_test.py" not in search_files
    assert "pkg/api/routes.py" in search_files

    assert "on" in outline_res["outline_text"]
    assert "job:publish" in outline_res["outline_text"]

    syms = extract_symbol_outline(".github/workflows/release.yaml", wf_lines)
    by_name = {s["name"]: s for s in syms}
    assert by_name["on"]["kind"] == "route"
    assert by_name["job:publish"]["kind"] == "function"
    enc = find_enclosing_symbol(syms, 12, kinds=("function", "method"))
    assert enc is not None and enc["start_line"] == 11


def test_prefix_stable_observations_fallback_cleanly_above_budget() -> None:
    obs = [
        {"tool": "code.read_lines", "args": {"relpath": "a.py", "start_line": 1, "end_line": 10}, "status": "ok", "output": "x" * 600},
        {"tool": "code.read_lines", "args": {"relpath": "b.py", "start_line": 1, "end_line": 10}, "status": "ok", "output": "y" * 600},
    ]
    # Under budget -> verbatim append-only
    t1, _, _ = format_prioritized_observations_with_visible(obs[:1], max_items=8, max_chars=2000, prefix_stable=True)
    t2, _, _ = format_prioritized_observations_with_visible(obs, max_items=8, max_chars=2000, prefix_stable=True)
    assert t2.startswith(t1 + "\n")

    # Above budget -> graceful compaction without exceeding budget
    t_tight, _, _ = format_prioritized_observations_with_visible(obs, max_items=8, max_chars=900, prefix_stable=True)
    assert len(t_tight) <= 950
