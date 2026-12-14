"""Branch deadline guard: no new request inside the final 15s head-room."""

from __future__ import annotations

from vulnagent.agent_runtime.interactive_loop import (
    InteractiveAgentLoop,
    InteractiveLoopConfig,
)
from vulnagent.llm.task_deadline import (
    remaining_request_budget_seconds,
    request_deadline_scope,
)


class _FakeLLM:
    capabilities = None


def test_request_deadline_scope_is_observable_and_positive() -> None:
    with request_deadline_scope(2.0):
        remaining = remaining_request_budget_seconds()
        assert remaining is not None
        assert 0.0 < remaining <= 2.0


def test_loop_refuses_request_inside_final_buffer() -> None:
    loop = InteractiveAgentLoop(
        _FakeLLM(),
        tools={},
        config=InteractiveLoopConfig(
            max_turns=1,
            max_wall_seconds=180.0,
            model_call_buffer_seconds=15.0,
        ),
    )

    class Controller:
        def __init__(self, elapsed: float) -> None:
            self._elapsed = elapsed

        def elapsed(self) -> float:
            return self._elapsed

    loop._active_budget_ctl = Controller(170.0)  # 10s left, inside 15s buffer
    assert loop._next_model_request_deadline() == 0.0

    loop._active_budget_ctl = Controller(100.0)  # 80s left, 65s request cap
    assert loop._next_model_request_deadline() == 65.0
