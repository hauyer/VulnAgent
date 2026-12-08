"""Milestone M3 unit tests: deterministic tool auto-grounding, canonical graph merge, DeadEndLedger."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

from vulnagent.agent_runtime.fact_graph import (
    FactKind,
    FactNode,
    LayeredFactGraph,
    canonical_symbol_id,
)
from vulnagent.agent_runtime.interactive_loop import (
    InteractiveAgentLoop,
    InteractiveLoopConfig,
)
from vulnagent.agent_runtime.working_memory import DeadEndLedger
from vulnagent.llm.base import BaseLLM, LLMResponse, LLMUsage
from vulnagent.research.code_browser import WorkspaceCodeBrowser


class _ScriptedM3LLM(BaseLLM):
    provider = "fake-m3"

    def __init__(self, responses: list[str]) -> None:
        self.responses = list(responses)
        self.prompts: list[str] = []
        self.calls = 0

    async def generate(self, prompt: str, system_prompt: str = "", **kwargs: Any) -> str:
        return (await self.generate_with_usage(prompt, system_prompt=system_prompt, **kwargs)).text

    async def generate_with_usage(
        self, prompt: str, system_prompt: str = "", **kwargs: Any,
    ) -> LLMResponse:
        self.prompts.append(prompt)
        idx = min(self.calls, len(self.responses) - 1)
        self.calls += 1
        return LLMResponse(
            text=self.responses[idx],
            usage=LLMUsage(prompt_tokens=500, cached_prompt_tokens=300, completion_tokens=80, total_tokens=580),
        )


def test_auto_grounding_preserves_call_graph_even_when_model_omits_facts_and_obs_evict(
    tmp_path: Path,
) -> None:
    (tmp_path / "pkg" / "routes").mkdir(parents=True)
    (tmp_path / "pkg" / "services").mkdir(parents=True)
    (tmp_path / "pkg" / "services" / "store.py").write_text(
        "import os\n"
        "def save_blob(rel_path, data):\n"
        "    target = os.path.join('/data', rel_path)\n"
        "    with open(target, 'wb') as fh:\n"
        "        fh.write(data)\n"
        "    return target\n",
        encoding="utf-8",
    )
    (tmp_path / "pkg" / "routes" / "files.py").write_text(
        "from pkg.services.store import save_blob\n"
        "@router.post('/upload')\n"
        "def upload_file(req):\n"
        "    return save_blob(req.path, req.data)\n",
        encoding="utf-8",
    )
    (tmp_path / "pkg" / "filler.py").write_text(
        "\n".join(f"VAR_{i} = '{'x' * 50}'" for i in range(40)) + "\n",
        encoding="utf-8",
    )

    browser = WorkspaceCodeBrowser(tmp_path)
    # Model NEVER emits manual "facts", calls find_callers + inspect_function_ops +
    # zero-hit search_text, then reads a big filler file that evicts Turn 1 obs!
    llm = _ScriptedM3LLM([
        json.dumps({
            "action": "call_tool",
            "rationale": "inspect sink ops and find callers",
            "tool_calls": [
                {"tool": "code.inspect_function_ops", "args": {"relpath": "pkg/services/store.py", "symbol": "save_blob"}},
                {"tool": "code.find_callers", "args": {"symbol": "save_blob", "def_file": "pkg/services/store.py"}},
                {"tool": "code.search_text", "args": {"query": "nonexistent_guard_xyz"}},
            ],
        }),
        json.dumps({
            "action": "call_tool",
            "phase": "critique",
            "rationale": "checked filler and refuted guarded endpoint",
            "hypothesis_delta": "pkg/routes/admin.py:10",
            "counter_evidence": "require_admin middleware blocks unauthenticated callers",
            "confidence": 0.2,
            "tool_calls": [
                {"tool": "code.read_lines", "args": {"relpath": "pkg/filler.py", "start_line": 1, "end_line": 40}},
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
        config=InteractiveLoopConfig(
            max_turns=5,
            observation_budget_chars=1400,
            enable_auto_fact_grounding=True,
            enable_dead_end_memory=True,
            prefix_stable_prompt=True,
        ),
        worker_name="m3_worker",
    )
    res = asyncio.run(loop.run(objective="Trace save_blob callers", initial_context="CTX"))
    assert res.stop_reason == "finished"

    # Canonical nodes and real calls edge exist in FactGraph even with 0 manual facts!
    sink_id = canonical_symbol_id("pkg/services/store.py", "save_blob")
    caller_id = canonical_symbol_id("pkg/routes/files.py", "upload_file")
    assert res.fact_graph.get(sink_id) is not None
    assert res.fact_graph.get(caller_id) is not None
    assert res.fact_graph.get(sink_id).metadata.get("ops_count", 0) >= 2
    paths = res.fact_graph.find_call_paths(max_hops=3)
    assert [caller_id, sink_id] in paths

    # DeadEndLedger captured BOTH zero-hit search and low-confidence critique guard!
    assert res.telemetry["auto_grounded_nodes"] >= 3
    assert res.telemetry["auto_grounded_edges"] >= 1
    assert res.telemetry["dead_end_zero_hits"] == 1
    assert res.telemetry["dead_end_guarded"] == 1
    assert "DEAD-ENDS & VERIFIED GUARDS" in llm.prompts[2]
    assert "nonexistent_guard_xyz" in llm.prompts[2]
    assert "require_admin" in llm.prompts[2]

    # Dead-end block lives strictly in Zone 3 (after Zone 1 + Zone 2), never busting Zone 1!
    zone1 = "OBJECTIVE:\nTrace save_blob callers\n\nINITIAL CONTEXT:\nCTX"
    assert llm.prompts[0].startswith(zone1)
    assert llm.prompts[1].startswith(zone1)
    assert llm.prompts[2].startswith(zone1)


def test_canonical_fact_graph_merge_enables_meet_in_the_middle_call_chains() -> None:
    g_a = LayeredFactGraph()
    g_b = LayeredFactGraph()

    ep_id = canonical_symbol_id("pkg/routes.py", "upload")
    mid_id = canonical_symbol_id("pkg/service.py", "process_upload")
    sink_id = canonical_symbol_id("pkg/storage.py", "write_blob")

    # Agent A (bottom-up) discovers process_upload -> write_blob
    g_a.upsert_node(FactNode(fact_id=mid_id, kind=FactKind.CODE_LOCATION.value, title="process_upload", source_agent="bottom_up_sink"))
    g_a.upsert_node(FactNode(fact_id=sink_id, kind=FactKind.CODE_LOCATION.value, title="write_blob", source_agent="bottom_up_sink"))
    g_a.add_edge(mid_id, sink_id, "calls")

    # Agent B (top-down) discovers upload -> process_upload
    g_b.upsert_node(FactNode(fact_id=ep_id, kind=FactKind.CODE_LOCATION.value, title="upload", source_agent="top_down_entry"))
    g_b.upsert_node(FactNode(fact_id=mid_id, kind=FactKind.CODE_LOCATION.value, title="process_upload", source_agent="top_down_entry"))
    g_b.add_edge(ep_id, mid_id, "calls")

    merged = LayeredFactGraph()
    merged.merge_from(g_a)
    stats = merged.merge_from(g_b)

    # Canonical entity resolution merges mid_id into ONE node observed by both agents!
    assert stats["shared_nodes"] == 1
    mid_node = merged.get(mid_id)
    assert mid_node is not None
    assert set(mid_node.metadata["observed_by"]) == {"bottom_up_sink", "top_down_entry"}

    # Meet-in-the-Middle graph traversal recovers the full 2-hop chain ep -> mid -> sink!
    chains = merged.find_call_paths(max_hops=3)
    assert [ep_id, mid_id, sink_id] in chains


def test_dead_end_ledger_dedup_merge_and_render() -> None:
    d1 = DeadEndLedger()
    assert d1.record_zero_hit("code.search_text", "missing_sym") is True
    assert d1.record_zero_hit("code.search_text", "MISSING_SYM") is False
    assert d1.record_guarded("api/admin.py:20", "Depends(get_admin_user)", turn=2) is True

    d2 = DeadEndLedger()
    d2.record_zero_hit("code.resolve_callee", "a.py->ghost")
    d1.merge_from(d2)
    assert len(d1.zero_hit_queries) == 2
    rendered = d1.render_ledger()
    assert "missing_sym" in rendered
    assert "a.py->ghost" in rendered
    assert "api/admin.py:20" in rendered
