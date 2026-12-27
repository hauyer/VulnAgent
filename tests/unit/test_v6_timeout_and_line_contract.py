"""v6 micro-fixes: 120s Skeptic timeout and entry/sink declaration-line contract."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

from vulnagent.agent_runtime.interactive_loop import (
    InteractiveAgentLoop,
    InteractiveLoopConfig,
)
from vulnagent.benchmark.vulngym.slice_first import _build_slice_review_prompt
from vulnagent.llm.base import (
    BaseLLM,
    LLMCapabilities,
    LLMResponse,
    LLMToolCall,
    LLMUsage,
)


def test_slice_review_prompt_pins_declaration_and_sink_lines() -> None:
    prompt = _build_slice_review_prompt(
        Path("."),
        [{
            "packet_id": "p1",
            "kind": "slice",
            "packet": {
                "cwe_guess": "CWE-1336",
                "sink_kind": "template",
                "unguarded": True,
                "entry_label": "handler",
                "sink_symbol": "render",
                "hop_count": 2,
                "call_path": ["handler", "render"],
                "guards": [],
            },
            "entry_file": "missing.py",
            "entry_line": 1,
            "sink_file": "missing.py",
            "sink_line": 1,
            "score": 1.0,
            "summary": "unguarded template render",
            "guard_context": "",
        }],
        {"vuln_title": "SSTI"},
    )
    assert "entry_line MUST point to the entry route decorator" in prompt
    assert "def / export / @router.*" in prompt
    assert "sink_line MUST point to the exact statement" in prompt
    assert "do not return an empty array []" in prompt


class _FinishCaptureLLM(BaseLLM):
    def __init__(self) -> None:
        self.descriptions: list[str] = []
        self.system_prompt = ""

    @property
    def capabilities(self) -> LLMCapabilities:
        return LLMCapabilities(native_tool_calling=True)

    async def generate(self, prompt: str, **kwargs: Any) -> str:
        return ""

    async def chat_with_tools(
        self,
        messages,
        *,
        tools=(),
        **kwargs: Any,
    ) -> LLMResponse:
        self.descriptions = [tool.description for tool in tools]
        self.system_prompt = next(
            (m.content for m in messages if m.role == "system"), "")
        return LLMResponse(
            text="",
            tool_calls=(LLMToolCall(
                id="finish",
                name="finish_investigation",
                arguments={"answer": {"findings": []}, "rationale": "done"},
            ),),
            usage=LLMUsage(prompt_tokens=10, completion_tokens=5),
        )


def test_finish_tool_and_system_prompt_state_line_contract() -> None:
    llm = _FinishCaptureLLM()
    loop = InteractiveAgentLoop(
        llm,
        {},
        config=InteractiveLoopConfig(max_turns=1, strict_turn_cap=True),
    )
    result = asyncio.run(loop.run(objective="find the sink"))
    assert result.stop_reason == "finished"
    finish_desc = next(d for d in llm.descriptions if "Line-number contract" in d)
    assert "entry route decorator" in finish_desc
    assert "def / export / @router.*" in finish_desc
    assert "critical_operation.line" in finish_desc
    assert "Line-number contract" in llm.system_prompt
    assert "entry route decorator" in llm.system_prompt