"""v5 final fixes: slice_first_reviewed ranking, strict_turn_cap, skeptic rule."""

from __future__ import annotations

import asyncio
from typing import Any

from vulnagent.agent_runtime.interactive_loop import (
    InteractiveAgentLoop,
    InteractiveLoopConfig,
)
from vulnagent.benchmark.vulngym.interactive_adapter import (
    _rank_interactive_findings_for_top_k,
)
from vulnagent.llm.base import (
    BaseLLM,
    LLMCapabilities,
    LLMResponse,
    LLMToolCall,
    LLMUsage,
)
from vulnagent.research.skeptic_verifier import SkepticCandidate, build_skeptic_prompt


def _finding(
    entry_file: str,
    entry_line: int,
    sink_file: str,
    sink_line: int,
    origin: str,
    **extra: Any,
) -> dict[str, Any]:
    return {
        "origin": origin,
        "entry_point": {"file": entry_file, "line": entry_line},
        "critical_operation": {"file": sink_file, "line": sink_line},
        **extra,
    }


def test_slice_first_reviewed_is_primary_and_beats_enclosing_anchors_in_top5() -> None:
    validated = [
        _finding(
            "prompts/prompt.py", 251, "utils/mustache.py", 382,
            "interactive_code_browser",
        ),
        _finding(
            "prompts/string.py", 121, "utils/mustache.py", 382,
            "interactive_code_browser",
        ),
        _finding(
            "utils/mustache.py", 433, "utils/mustache.py", 382,
            "interactive_code_browser",
        ),
        _finding(
            "partners/renderers.py", 16, "utils/mustache.py", 382,
            "interactive_code_browser",
        ),
        _finding(
            "prompts/string.py", 111, "utils/mustache.py", 382,
            "interactive_code_browser:slice_first_reviewed",
            reviewed=True,
        ),
        _finding(
            "prompts/string.py", 111, "utils/mustache.py", 346,
            "interactive_code_browser:enclosing_both_anchor",
        ),
        _finding(
            "prompts/prompt.py", 251, "utils/mustache.py", 346,
            "interactive_code_browser:enclosing_sink_anchor",
        ),
        _finding(
            "prompts/string.py", 121, "utils/mustache.py", 346,
            "interactive_code_browser:enclosing_sink_anchor",
        ),
        _finding(
            "prompts/base.py", 408, "utils/mustache.py", 382,
            "interactive_code_browser:caller_backtrack_hop1",
        ),
    ]
    ranked = _rank_interactive_findings_for_top_k(validated)
    assert len(ranked) == len(validated)  # lossless
    top5 = ranked[:5]
    assert top5[0]["origin"] == "interactive_code_browser:slice_first_reviewed"
    assert top5[0]["entry_point"] == {"file": "prompts/string.py", "line": 111}
    assert all("anchor" not in item["origin"] for item in top5)


class _StrictLoopFakeLLM(BaseLLM):
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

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
        tool_choice: str | dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> LLMResponse:
        self.calls.append({
            "tool_names": [tool.name for tool in tools],
            "tool_choice": tool_choice,
        })
        turn = len(self.calls)
        if turn < 3:
            return LLMResponse(
                text="",
                tool_calls=(LLMToolCall(
                    id=f"call_{turn}",
                    name="probe",
                    arguments={"path": "a.py"},
                ),),
                usage=LLMUsage(prompt_tokens=10, completion_tokens=2),
            )
        return LLMResponse(
            text="",
            tool_calls=(LLMToolCall(
                id="call_finish",
                name="finish_investigation",
                arguments={
                    "answer": {
                        "findings": [{
                            "entry_point": {"file": "a.py", "line": 1},
                            "critical_operation": {"file": "a.py", "line": 2},
                        }],
                    },
                    "rationale": "verified",
                },
            ),),
            usage=LLMUsage(prompt_tokens=12, completion_tokens=4),
        )


async def _probe_tool(path: str) -> str:
    return f"read {path}"


def test_strict_turn_cap_makes_max_turns_a_strict_llm_call_cap() -> None:
    llm = _StrictLoopFakeLLM()
    loop = InteractiveAgentLoop(
        llm,
        {"probe": _probe_tool},
        config=InteractiveLoopConfig(
            max_turns=3,
            strict_turn_cap=True,
            max_tool_calls_per_turn=1,
        ),
    )
    result = asyncio.run(loop.run(objective="find sink"))
    assert len(llm.calls) == 3
    assert result.stop_reason == "finished"
    assert result.final_answer["findings"]
    assert llm.calls[0]["tool_names"] == ["probe", "finish_investigation"]
    assert llm.calls[0]["tool_choice"] is None
    assert llm.calls[2]["tool_names"] == ["finish_investigation"]
    assert llm.calls[2]["tool_choice"] == {
        "type": "function",
        "function": {"name": "finish_investigation"},
    }


def test_skeptic_prompt_states_unambiguous_three_state_rule() -> None:
    prompt = build_skeptic_prompt(SkepticCandidate(
        candidate_id="c1",
        entry_file="a.py",
        entry_line=1,
        sink_file="a.py",
        sink_line=2,
        claim_brief="source reaches sink",
    ))
    assert "Return verdict='supported' when source_to_sink_linked=true" in prompt
    assert "blocking_guard_verified=false" in prompt
    assert "cwe_semantics_match=true" in prompt
    assert "Return verdict='refuted' ONLY when" in prompt
    assert "Return verdict='uncertain' ONLY when" in prompt
    assert "without a verifiable guard or sanitizer report uncertain" not in prompt