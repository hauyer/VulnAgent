"""Stage E1 tests: native multi-turn messages[] + tools=[], KV-cache prefix immutability,
BudgetedLLM forwarding, ToolRegistry consumption, and WP0-A ModelCallRecorder observability.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import httpx
import pytest

from vulnagent.agent_runtime.interactive_loop import (
    InteractiveAgentLoop,
    InteractiveLoopConfig,
)
from vulnagent.agent_runtime.tool_registry import ToolRegistry, ToolSpec
from vulnagent.llm.base import BaseLLM, LLMResponse, LLMUsage
from vulnagent.llm.budget import BudgetedLLM, RunBudget
from vulnagent.llm.observability import ModelCallRecorder
from vulnagent.llm.openai_compatible import DeepSeekAdapter
from vulnagent.research.code_browser import WorkspaceCodeBrowser


def _make_mock_deepseek(
    responses: list[dict[str, Any]],
    captured_payloads: list[dict[str, Any]],
) -> DeepSeekAdapter:
    """Create a real DeepSeekAdapter backed by httpx.MockTransport."""
    queue = list(responses)

    def _handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured_payloads.append(body)
        if not queue:
            payload = {
                "id": "chatcmpl-fallback",
                "model": "deepseek-chat",
                "choices": [
                    {
                        "index": 0,
                        "finish_reason": "tool_calls",
                        "message": {
                            "role": "assistant",
                            "content": None,
                            "tool_calls": [
                                {
                                    "id": "call_fallback",
                                    "type": "function",
                                    "function": {
                                        "name": "finish_investigation",
                                        "arguments": json.dumps({"answer": {"findings": []}}),
                                    },
                                }
                            ],
                        },
                    }
                ],
                "usage": {
                    "prompt_tokens": 500,
                    "completion_tokens": 30,
                    "total_tokens": 530,
                    "prompt_cache_hit_tokens": 448,
                },
            }
        else:
            payload = queue.pop(0)
        return httpx.Response(200, json=payload, headers={"x-request-id": "req-e1-test"})

    return DeepSeekAdapter(
        api_key="sk-test-only",
        base_url="https://mock.deepseek.invalid/v1",
        model="deepseek-chat",
        transport=httpx.MockTransport(_handler),
    )


@pytest.mark.asyncio
async def test_openai_compatible_native_tools_wire_protocol_and_prefix_immutability(
    tmp_path: Path,
) -> None:
    (tmp_path / "core").mkdir()
    (tmp_path / "core" / "sink.py").write_text(
        "import subprocess\n"
        "def exec_cmd(cmd):\n"
        "    return subprocess.run(cmd, shell=True)\n",
        encoding="utf-8",
    )
    (tmp_path / "api.py").write_text(
        "from core.sink import exec_cmd\n"
        "def handle(req):\n"
        "    return exec_cmd(req.cmd)\n",
        encoding="utf-8",
    )

    captured: list[dict[str, Any]] = []
    adapter = _make_mock_deepseek(
        responses=[
            # Turn 1: model emits 2 parallel native tool calls with content=None
            {
                "id": "cmpl-1",
                "model": "deepseek-chat",
                "choices": [
                    {
                        "index": 0,
                        "finish_reason": "tool_calls",
                        "message": {
                            "role": "assistant",
                            "content": None,
                            "tool_calls": [
                                {
                                    "id": "tc_1",
                                    "type": "function",
                                    "function": {
                                        "name": "code__read_symbol",
                                        "arguments": json.dumps({"relpath": "core/sink.py", "symbol": "exec_cmd"}),
                                    },
                                },
                                {
                                    "id": "tc_2",
                                    "type": "function",
                                    "function": {
                                        "name": "code__find_callers",
                                        "arguments": json.dumps({"symbol": "exec_cmd", "def_file": "core/sink.py"}),
                                    },
                                },
                            ],
                        },
                    }
                ],
                "usage": {"prompt_tokens": 600, "completion_tokens": 50, "prompt_cache_hit_tokens": 0},
            },
            # Turn 2: model reads caller file
            {
                "id": "cmpl-2",
                "model": "deepseek-chat",
                "choices": [
                    {
                        "index": 0,
                        "finish_reason": "tool_calls",
                        "message": {
                            "role": "assistant",
                            "content": "Checking caller handle in api.py.",
                            "tool_calls": [
                                {
                                    "id": "tc_3",
                                    "type": "function",
                                    "function": {
                                        "name": "code__read_lines",
                                        "arguments": json.dumps({"relpath": "api.py", "start_line": 1, "end_line": 5}),
                                    },
                                }
                            ],
                        },
                    }
                ],
                "usage": {"prompt_tokens": 900, "completion_tokens": 40, "prompt_cache_hit_tokens": 576},
            },
            # Turn 3: model finishes via finish_investigation
            {
                "id": "cmpl-3",
                "model": "deepseek-chat",
                "choices": [
                    {
                        "index": 0,
                        "finish_reason": "tool_calls",
                        "message": {
                            "role": "assistant",
                            "content": None,
                            "tool_calls": [
                                {
                                    "id": "tc_4",
                                    "type": "function",
                                    "function": {
                                        "name": "finish_investigation",
                                        "arguments": json.dumps({
                                            "answer": {
                                                "findings": [
                                                    {
                                                        "entry_point": {"file": "api.py", "line": 2},
                                                        "critical_operation": {"file": "core/sink.py", "line": 3},
                                                    }
                                                ]
                                            },
                                            "rationale": "handle -> exec_cmd -> subprocess.run",
                                            "counter_evidence": "no shell sanitization in handle",
                                            "confidence": 0.9,
                                        }),
                                    },
                                }
                            ],
                        },
                    }
                ],
                "usage": {"prompt_tokens": 1150, "completion_tokens": 80, "prompt_cache_hit_tokens": 896},
            },
        ],
        captured_payloads=captured,
    )

    browser = WorkspaceCodeBrowser(tmp_path)
    loop = InteractiveAgentLoop(
        adapter,
        browser.as_async_tools(),
        tool_descriptions=browser.tool_descriptions(),
        tool_schemas=browser.tool_schemas(),
        config=InteractiveLoopConfig(max_turns=5, max_tool_calls_per_turn=3),
        worker_name="e1_native_worker",
    )
    res = await loop.run(
        objective="Find command injection entry and sink",
        initial_context="Check core/sink.py and api.py",
    )

    assert res.stop_reason == "finished"
    assert res.telemetry["protocol_mode"] == "native_tools"
    assert len(captured) == 3

    # 1. Wire tool names must match OpenAI/DeepSeek ^[A-Za-z0-9_-]{1,64}$ (no dots!)
    wire_tool_names = [t["function"]["name"] for t in captured[0]["tools"]]
    assert all(re.fullmatch(r"[A-Za-z0-9_-]{1,64}", n) for n in wire_tool_names)
    assert "code__read_symbol" in wire_tool_names
    assert "finish_investigation" in wire_tool_names
    assert "response_format" not in captured[0]

    # 2. Strict append-only KV-cache prefix immutability across ALL turns!
    m1 = captured[0]["messages"]
    m2 = captured[1]["messages"]
    m3 = captured[2]["messages"]
    assert len(m1) == 2  # [system, user]
    assert len(m2) == 5  # [system, user, assistant(tc1,tc2), tool(tc1), tool(tc2)]
    assert len(m3) == 7  # + [assistant(tc3), tool(tc3)]
    assert json.dumps(m2[: len(m1)], sort_keys=True) == json.dumps(m1, sort_keys=True)
    assert json.dumps(m3[: len(m2)], sort_keys=True) == json.dumps(m2, sort_keys=True)
    assert captured[1]["tools"] == captured[0]["tools"]
    assert captured[2]["tools"] == captured[0]["tools"]

    # 3. Canonical FactGraph + ReadCoverageMemory populated identically
    assert res.fact_graph.get("sym:core/sink.py:exec_cmd") is not None
    assert res.fact_graph.get("sym:api.py:handle") is not None
    assert res.read_coverage["unique_files_read"] == 2
    assert len(res.final_answer["findings"]) == 1


@pytest.mark.asyncio
async def test_native_tools_excess_calls_emit_matching_tool_call_ids(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    captured: list[dict[str, Any]] = []
    adapter = _make_mock_deepseek(
        responses=[
            {
                "id": "cmpl-excess",
                "model": "deepseek-chat",
                "choices": [
                    {
                        "index": 0,
                        "finish_reason": "tool_calls",
                        "message": {
                            "role": "assistant",
                            "content": None,
                            "tool_calls": [
                                {"id": "c1", "type": "function", "function": {"name": "code__list_files", "arguments": "{}"}},
                                {"id": "c2", "type": "function", "function": {"name": "code__read_lines", "arguments": '{"relpath":"a.py","start_line":1,"end_line":2}'}},
                                {"id": "c3", "type": "function", "function": {"name": "code__search_text", "arguments": '{"query":"x"}'}},
                            ],
                        },
                    }
                ],
                "usage": {"prompt_tokens": 300, "completion_tokens": 30},
            },
            {
                "id": "cmpl-done",
                "model": "deepseek-chat",
                "choices": [
                    {
                        "index": 0,
                        "finish_reason": "tool_calls",
                        "message": {
                            "role": "assistant",
                            "content": None,
                            "tool_calls": [
                                {"id": "c4", "type": "function", "function": {"name": "finish_investigation", "arguments": '{"answer":{"ok":true}}'}},
                            ],
                        },
                    }
                ],
                "usage": {"prompt_tokens": 500, "completion_tokens": 20},
            },
        ],
        captured_payloads=captured,
    )
    browser = WorkspaceCodeBrowser(tmp_path)
    loop = InteractiveAgentLoop(
        adapter,
        browser.as_async_tools(),
        tool_descriptions=browser.tool_descriptions(),
        tool_schemas=browser.tool_schemas(),
        config=InteractiveLoopConfig(max_turns=3, max_tool_calls_per_turn=2),
    )
    res = await loop.run(objective="Test excess parallel tool calls")
    assert res.stop_reason == "finished"
    assert res.tool_calls_executed == 2
    # Turn 2 messages MUST carry role='tool' for c1, c2, AND c3 (OpenAI/DeepSeek wire requirement!)
    tool_msgs = [m for m in captured[1]["messages"] if m["role"] == "tool"]
    assert [m["tool_call_id"] for m in tool_msgs] == ["c1", "c2", "c3"]
    assert "skipped_turn_cap" in tool_msgs[2]["content"]


@pytest.mark.asyncio
async def test_budgeted_llm_forwards_native_tools_and_enforces_hard_cap(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("def f():\n    return 1\n", encoding="utf-8")
    captured: list[dict[str, Any]] = []
    raw_adapter = _make_mock_deepseek(
        responses=[
            {
                "id": "cmpl-b1",
                "model": "deepseek-chat",
                "choices": [
                    {
                        "index": 0,
                        "finish_reason": "tool_calls",
                        "message": {
                            "role": "assistant",
                            "content": None,
                            "tool_calls": [
                                {"id": "b1", "type": "function", "function": {"name": "code__list_files", "arguments": "{}"}},
                            ],
                        },
                    }
                ],
                "usage": {"prompt_tokens": 200, "completion_tokens": 20},
            }
        ],
        captured_payloads=captured,
    )
    budgeted = BudgetedLLM(
        raw_adapter,
        RunBudget(run_id="e1-run", agent_name="worker", max_calls=1),
    )
    browser = WorkspaceCodeBrowser(tmp_path)
    loop = InteractiveAgentLoop(
        budgeted,
        browser.as_async_tools(),
        tool_descriptions=browser.tool_descriptions(),
        tool_schemas=browser.tool_schemas(),
        config=InteractiveLoopConfig(max_turns=4),
    )
    res = await loop.run(objective="Test hard budget cap in native mode")
    assert res.telemetry["protocol_mode"] == "native_tools"
    assert res.stop_reason == "budget_exhausted"
    assert budgeted.ledger.calls == 1
    assert len(captured) == 1


@pytest.mark.asyncio
async def test_tool_registry_direct_consumption_and_wp0a_observability(tmp_path: Path) -> None:
    registry = ToolRegistry()

    async def _echo(**kwargs: Any) -> dict[str, Any]:
        return {"echoed": str(kwargs.get("msg") or "")}

    registry.register(
        ToolSpec(
            name="demo.echo",
            description="Echo a message back.",
            adapter=_echo,
            owner="test",
            capability_type="demo",
            input_schema={
                "type": "object",
                "properties": {"msg": {"type": "string"}},
                "required": ["msg"],
            },
        )
    )

    captured: list[dict[str, Any]] = []
    adapter = _make_mock_deepseek(
        responses=[
            {
                "id": "cmpl-r1",
                "model": "deepseek-chat",
                "choices": [
                    {
                        "index": 0,
                        "finish_reason": "tool_calls",
                        "message": {
                            "role": "assistant",
                            "content": None,
                            "tool_calls": [
                                {"id": "r1", "type": "function", "function": {"name": "demo__echo", "arguments": '{"msg":"hello"}'}},
                            ],
                        },
                    }
                ],
                "usage": {"prompt_tokens": 180, "completion_tokens": 20},
            },
            {
                "id": "cmpl-r2",
                "model": "deepseek-chat",
                "choices": [
                    {
                        "index": 0,
                        "finish_reason": "tool_calls",
                        "message": {
                            "role": "assistant",
                            "content": None,
                            "tool_calls": [
                                {"id": "r2", "type": "function", "function": {"name": "finish_investigation", "arguments": '{"answer":{"echo":"hello"}}'}},
                            ],
                        },
                    }
                ],
                "usage": {"prompt_tokens": 240, "completion_tokens": 25, "prompt_cache_hit_tokens": 160},
            },
        ],
        captured_payloads=captured,
    )
    obs_ws = tmp_path / "obs"
    recorder = ModelCallRecorder()
    loop = InteractiveAgentLoop(
        adapter,
        tool_registry=registry,
        tool_names=["demo.echo"],
        config=InteractiveLoopConfig(max_turns=3),
        worker_name="reg_worker",
        model_call_recorder=recorder,
        observability_workspace=obs_ws,
        observability_run_id="run-e1-obs",
        observability_task_id="task-e1-obs",
        model_purpose="interactive_test",
    )
    res = await loop.run(objective="SECRET_PROMPT_MARKER echo hello")
    assert res.stop_reason == "finished"
    assert res.final_answer == {"echo": "hello"}

    # Verify schema propagated from ToolRegistry
    echo_tool = next(t for t in captured[0]["tools"] if t["function"]["name"] == "demo__echo")
    assert echo_tool["function"]["parameters"]["required"] == ["msg"]

    # Verify WP0-A ContextManifest + ModelCallRecorder artifacts written without prompt leakage
    manifests = list((obs_ws / "context_manifests").glob("*.json"))
    calls = list((obs_ws / "model_calls").glob("*.json"))
    assert len(manifests) == 2
    assert len(calls) == 2
    assert (obs_ws / "model_calls.jsonl").is_file()
    for p in (*manifests, *calls):
        raw = p.read_text(encoding="utf-8")
        assert "SECRET_PROMPT_MARKER" not in raw


@pytest.mark.asyncio
async def test_legacy_llm_without_native_tools_auto_falls_back_to_json_text() -> None:
    class _LegacyFakeLLM(BaseLLM):
        async def generate(self, prompt: str, **kwargs: Any) -> str:
            return json.dumps({"action": "finish", "answer": {"mode": "legacy"}})

    loop = InteractiveAgentLoop(_LegacyFakeLLM(), {}, config=InteractiveLoopConfig(max_turns=2))
    res = await loop.run(objective="Check legacy fallback")
    assert res.stop_reason == "finished"
    assert res.telemetry["protocol_mode"] == "json_text"
    assert res.final_answer == {"mode": "legacy"}
