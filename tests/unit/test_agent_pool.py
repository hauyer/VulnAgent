"""Agent pool tests."""

from __future__ import annotations

from vulnagent.agent_runtime.agent_pool import AgentPool, NarrowTask


class TestAgentPool:
    def test_dispatch_tasks(self) -> None:
        pool = AgentPool(max_concurrent=5)
        tasks = [NarrowTask(f"t-{i}", f"probe sink {i}", {}) for i in range(3)]
        results = pool.dispatch(tasks)
        assert len(results) == 3
        assert all("task_id" in r for r in results)

    def test_concurrent_cap(self) -> None:
        pool = AgentPool(max_concurrent=2)
        tasks = [NarrowTask(f"t-{i}", f"task {i}", {}) for i in range(5)]
        results = pool.dispatch(tasks)
        assert len(results) == 2
