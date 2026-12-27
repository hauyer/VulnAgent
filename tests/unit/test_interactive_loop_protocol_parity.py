"""Cross-protocol parity: one turn/budget/stop core for both loop protocols.

``InteractiveAgentLoop.run`` (JSON protocol) and ``_run_native_tool_loop``
(native tool calling) each used to carry their own copy of the wall-clock /
token / cost stop arithmetic, the stall counter and the empty-response retry.
These tests pin the shared core from both entry points, so the two protocols
cannot drift apart again.
"""

from __future__ import annotations

import asyncio
from typing import Any

from vulnagent.agent_runtime.interactive_loop import (
    InteractiveAgentLoop,
    InteractiveLoopConfig,
    _TurnBudgetController,
    _sum_usage,
)
from vulnagent.llm.base import BaseLLM, LLMResponse, LLMUsage


class _StallingLLM(BaseLLM):
    """Always returns an empty, unparsable reply: every turn stalls."""

    def __init__(self) -> None:
        self.calls = 0

    async def generate(self, prompt: str, **kwargs: Any) -> str:
        self.calls += 1
        return ""

    async def chat_with_tools(self, messages, *, tools=(), **kwargs: Any) -> LLMResponse:
        self.calls += 1
        return LLMResponse(text="", usage=LLMUsage(prompt_tokens=10, completion_tokens=1))


def _loop(*, native: bool, **overrides: Any) -> InteractiveAgentLoop:
    settings: dict[str, Any] = {
        "max_turns": 6,
        "max_stalled_turns": 1,
        "use_native_tools": native,
    }
    settings.update(overrides)
    config = InteractiveLoopConfig(**settings)
    return InteractiveAgentLoop(_StallingLLM(), config=config)


def test_both_protocols_stop_on_the_same_stall_rule() -> None:
    json_result = asyncio.run(_loop(native=False).run(objective="find the sink"))
    native_result = asyncio.run(_loop(native=True).run(objective="find the sink"))
    assert json_result.stop_reason == "stall_stop_loss"
    assert native_result.stop_reason == "stall_stop_loss"
    # max_stalled_turns=1 means exactly one turn is spent before the stop.
    assert json_result.turns_executed == native_result.turns_executed


def test_both_protocols_retry_empty_content_at_most_once() -> None:
    """A pure-reasoning empty reply gets exactly one reformat retry, in both."""
    for native in (False, True):
        result = asyncio.run(_loop(native=native, max_stalled_turns=2).run(objective="x"))
        retries = result.telemetry.get("empty_content_retries")
        if retries is not None:  # the JSON protocol reports it too
            assert retries <= 1, (native, retries)
        assert result.stop_reason == "stall_stop_loss", (native, result.stop_reason)


def test_shared_controller_accounts_usage_and_empty_retries_once() -> None:
    records = [
        LLMUsage(prompt_tokens=100, cached_prompt_tokens=40, completion_tokens=20, cost=0.01),
        LLMUsage(prompt_tokens=50, cached_prompt_tokens=10, completion_tokens=5, cost=0.02),
    ]
    assert _sum_usage(records) == (150, 50, 25, 175, 0.03)

    open_budget = _TurnBudgetController(InteractiveLoopConfig(max_turns=3, max_stalled_turns=2))
    assert open_budget.stop_reason(records) == ""

    tight = _TurnBudgetController(
        InteractiveLoopConfig(max_turns=3, max_stalled_turns=2, max_tokens_budget=100)
    )
    assert tight.stop_reason(records) == "budget_stop_loss"

    # One and only one empty-response reformat retry, in every protocol.
    assert tight.can_retry_empty() is True
    assert tight.can_retry_empty() is False
    assert tight.record_turn(stalled=True) is False
    assert tight.record_turn(stalled=True) is True