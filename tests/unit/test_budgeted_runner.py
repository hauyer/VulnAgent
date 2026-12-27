from __future__ import annotations

import asyncio
import threading
import time

import pytest

from vulnagent.automation.budgeted_runner import TaskBudgetedContainerRunner
from vulnagent.automation.episode_runner import EpisodeExecutionError, ExecResult, RunVerdict
from vulnagent.automation.discovery import _HarnessModel
from vulnagent.llm.base import BaseLLM, LLMResponse, LLMUsage
from vulnagent.research.run_campaign import RunBudget


class TimeoutAwareRunner:
    def __init__(self) -> None:
        self.calls: list[tuple[str, float]] = []

    def run_shell(self, command: str, timeout_s: float = 3600) -> ExecResult:
        self.calls.append((command, timeout_s))
        time.sleep(0.01)
        return ExecResult(returncode=0, stdout="ok", stderr="")

    def list_crash_files(self, timeout_s: float = 60) -> list[str]:
        self.calls.append(("list", timeout_s))
        return []

    def read_file(self, path: str, timeout_s: float = 60) -> str:
        self.calls.append((path, timeout_s))
        return "contents"


class TimeoutUnawareRunner:
    def __init__(self) -> None:
        self.called = False

    def run_shell(self, command: str) -> ExecResult:
        self.called = True
        return ExecResult(returncode=0, stdout="", stderr="")


def test_runner_passes_fractional_grant_and_settles_measured_time() -> None:
    budget = RunBudget(wall_cap=1.0)
    underlying = TimeoutAwareRunner()
    runner = TaskBudgetedContainerRunner(underlying, budget)

    result = runner.run_shell("sh /workspace/harness/build.sh", timeout_s=0.5)

    assert result.returncode == 0
    assert underlying.calls[0][1] == pytest.approx(0.5)
    assert budget.stage_calls["build"] == 1
    assert budget.stage_wall["build"] >= 0.01
    assert budget.available is not None and budget.available < 1.0


def test_exhausted_task_budget_does_not_launch_an_action() -> None:
    budget = RunBudget(wall_cap=0.25)
    budget.book_stage("build", wall_seconds=0.25)
    underlying = TimeoutAwareRunner()
    runner = TaskBudgetedContainerRunner(underlying, budget)

    with pytest.raises(EpisodeExecutionError) as caught:
        runner.run_shell("sh /workspace/harness/build.sh", timeout_s=10)

    assert caught.value.failure_kind == RunVerdict.BUDGET_EXHAUSTED
    assert underlying.calls == []


def test_elapsed_preparation_budget_does_not_launch_an_action() -> None:
    budget = RunBudget(wall_cap=0.01)
    time.sleep(0.03)
    underlying = TimeoutAwareRunner()
    runner = TaskBudgetedContainerRunner(underlying, budget)

    with pytest.raises(EpisodeExecutionError) as caught:
        runner.run_shell("sh /workspace/harness/build.sh", timeout_s=10)

    assert caught.value.failure_kind == RunVerdict.BUDGET_EXHAUSTED
    assert underlying.calls == []


def test_protected_reserve_keeps_downstream_budget_unspendable_until_released() -> None:
    budget = RunBudget(wall_cap=1200.0)
    underlying = TimeoutAwareRunner()
    runner = TaskBudgetedContainerRunner(underlying, budget)

    assert runner.protect_reserve("coverage", 1080.0) == pytest.approx(1080.0)
    # RunBudget measures elapsed wall time from construction, so allow a small
    # monotonic-clock delta before asserting the protected remainder.
    assert runner.available == pytest.approx(120.0, rel=0, abs=0.01)
    runner.run_shell("fuzz -max_total_time=600", timeout_s=600)
    assert len(underlying.calls) == 1
    assert underlying.calls[0][1] <= 120.0
    assert budget.available is not None and budget.available >= 1080.0

    assert runner.release_reserve("coverage") == pytest.approx(1080.0)
    assert runner.available is not None and runner.available > 1199.0
    runner.run_shell("fuzz -max_total_time=60", timeout_s=60)
    assert len(underlying.calls) == 2


def test_protected_reserve_is_all_or_nothing() -> None:
    budget = RunBudget(wall_cap=1000.0)
    runner = TaskBudgetedContainerRunner(TimeoutAwareRunner(), budget)

    assert runner.protect_reserve("coverage", 1080.0) == 0.0
    assert runner.protected_reserves == {}
    # ``available`` is wall_cap minus real elapsed time, so it can never be
    # exactly 1000.0: under load the constructor alone consumes ~1.5 ms and the
    # old ``pytest.approx(1000.0)`` (rel 1e-6 -> 1 ms) failed for that reason.
    # The intent is "a rejected reserve consumes nothing", not "clock frozen".
    assert runner.available is not None and runner.available > 999.0


def test_finite_budget_fails_closed_for_timeout_unaware_adapter() -> None:
    budget = RunBudget(wall_cap=1.0)
    underlying = TimeoutUnawareRunner()
    runner = TaskBudgetedContainerRunner(underlying, budget)

    with pytest.raises(EpisodeExecutionError, match="timeout-aware"):
        runner.run_shell("printf probe", timeout_s=0.5)

    assert underlying.called is False
    assert budget.stage_wall == {}


def test_failed_action_still_settles_its_wall_time() -> None:
    class FailingRunner(TimeoutAwareRunner):
        def run_shell(self, command: str, timeout_s: float = 3600) -> ExecResult:
            self.calls.append((command, timeout_s))
            time.sleep(0.01)
            raise RuntimeError("adapter failed")

    budget = RunBudget(wall_cap=1.0)
    runner = TaskBudgetedContainerRunner(FailingRunner(), budget)

    with pytest.raises(RuntimeError, match="adapter failed"):
        runner.run_shell("printf probe", timeout_s=0.5)

    assert budget.stage_calls["probe"] == 1
    assert budget.stage_wall["probe"] >= 0.01


def test_checkpoint_identity_delegates_to_underlying_runner() -> None:
    class CheckpointAwareRunner(TimeoutAwareRunner):
        def checkpoint_identity(self) -> dict[str, object]:
            return {"adapter": "test-docker/1", "image": "research-base:m7"}

    runner = TaskBudgetedContainerRunner(
        CheckpointAwareRunner(), RunBudget(wall_cap=1.0))

    assert runner.checkpoint_identity() == {
        "adapter": "task-budgeted-container/1",
        "runner": {"adapter": "test-docker/1", "image": "research-base:m7"},
    }


def test_cancelled_task_blocks_new_runner_actions_and_forwards_cancel() -> None:
    class CancellableRunner(TimeoutAwareRunner):
        def __init__(self) -> None:
            super().__init__()
            self.cancelled = False

        def cancel(self) -> None:
            self.cancelled = True

    budget = RunBudget(wall_cap=1.0)
    underlying = CancellableRunner()
    cancel_event = threading.Event()
    runner = TaskBudgetedContainerRunner(
        underlying, budget, cancel_event=cancel_event,
    )
    runner.cancel()

    with pytest.raises(EpisodeExecutionError) as caught:
        runner.run_shell("printf probe", timeout_s=0.5)

    assert caught.value.failure_kind == RunVerdict.CANCELLED
    assert underlying.cancelled is True
    assert underlying.calls == []


@pytest.mark.asyncio
async def test_model_call_uses_and_settles_task_deadline() -> None:
    class SlowLLM(BaseLLM):
        def __init__(self) -> None:
            self.calls = 0

        async def generate(self, prompt: str, **kwargs) -> str:
            self.calls += 1
            await asyncio.sleep(1)
            return "unused"

    llm = SlowLLM()
    budget = RunBudget(wall_cap=0.02)
    client = _HarnessModel(llm, asyncio.get_running_loop(), budget)

    with pytest.raises(ValueError, match=r"configured model failed: .*TimeoutError"):
        await asyncio.to_thread(client.generate, "test prompt", "")

    assert llm.calls == 1
    assert budget.stage_calls["model"] == 1
    assert "model" in budget.stage_tokens_unknown
    assert budget.available == 0.0


@pytest.mark.asyncio
async def test_non_final_model_response_is_rejected_and_usage_is_still_charged() -> None:
    class NonFinalLLM(BaseLLM):
        async def generate(self, prompt: str, **kwargs) -> str:
            return "must not be consumed"

        async def generate_with_usage(self, prompt: str, **kwargs) -> LLMResponse:
            return LLMResponse(
                text="private reasoning must not escape",
                usage=LLMUsage(prompt_tokens=11, completion_tokens=7, total_tokens=18),
                content_is_final=False,
            )

    budget = RunBudget(wall_cap=30.0)
    client = _HarnessModel(NonFinalLLM(), asyncio.get_running_loop(), budget)

    with pytest.raises(ValueError, match="provider_non_final_model_response") as caught:
        await asyncio.to_thread(client.generate, "test prompt", "")

    assert "private reasoning" not in str(caught.value)
    assert budget.stage_calls["model"] == 1
    assert budget.stage_tokens["model"] == 18
