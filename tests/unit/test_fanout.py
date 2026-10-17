"""P1-3: bounded fan-out for long-running sub-tasks."""

import asyncio

import pytest

from vulnagent.agent_runtime import (
    FanoutBoundError,
    FanoutManager,
    FanoutPolicy,
)


async def test_fanout_runs_all_items_under_concurrency_ceiling() -> None:
    manager = FanoutManager(FanoutPolicy(max_concurrency=3, max_depth=2))
    active = 0
    peak = 0

    async def worker(item: int) -> int:
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        await asyncio.sleep(0.02)
        active -= 1
        return item * 2

    results = await manager.run_bounded(range(6), worker)

    assert results == [0, 2, 4, 6, 8, 10]
    assert peak <= 3


async def test_fanout_rejects_excess_batch_size_before_working() -> None:
    manager = FanoutManager(FanoutPolicy(max_concurrency=3, max_depth=3, max_items=4))
    ran: list[int] = []

    async def worker(item: int) -> int:
        ran.append(item)
        return item

    with pytest.raises(FanoutBoundError, match="max_items=4"):
        await manager.run_bounded(range(6), worker)

    assert ran == []  # nothing executed: bounds are policy, not luck


async def test_fanout_rejects_excess_depth() -> None:
    manager = FanoutManager(FanoutPolicy(max_concurrency=4, max_depth=2))

    async def worker(item: int) -> int:
        return item

    with pytest.raises(FanoutBoundError, match="max_depth=2"):
        await manager.run_bounded([1], worker, depth=2)


def test_policy_rejects_invalid_ceilings() -> None:
    with pytest.raises(ValueError, match="max_concurrency"):
        FanoutPolicy(max_concurrency=0)
    with pytest.raises(ValueError, match="max_depth"):
        FanoutPolicy(max_depth=0)
    with pytest.raises(ValueError, match="max_items"):
        FanoutPolicy(max_items=0)


def test_runtime_policy_carries_fanout_ceilings() -> None:
    from vulnagent.agent_runtime import RuntimePolicy

    policy = RuntimePolicy(max_fanout_concurrency=4, max_fanout_depth=3)
    assert policy.max_fanout_concurrency == 4
    assert policy.max_fanout_depth == 3
    with pytest.raises(ValueError, match="max_fanout_concurrency"):
        RuntimePolicy(max_fanout_concurrency=0)
