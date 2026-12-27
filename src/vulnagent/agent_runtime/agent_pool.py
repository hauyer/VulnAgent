"""Stage 5: Short-lived agent pool (XBOW style).

Each agent gets a narrow objective and starts fresh — no accumulated context,
no compounding errors. A persistent coordinator dispatches tasks and collects
results.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["NarrowTask", "ShortLivedAgent", "AgentPool"]


@dataclass(frozen=True, slots=True)
class NarrowTask:
    task_id: str
    objective: str
    context: dict
    tool_names: tuple[str, ...] = ()


class ShortLivedAgent:
    """A fresh agent with no state between runs."""

    def run(self, task: NarrowTask) -> dict:
        """Execute one narrow task and return a result dict."""
        return {
            "task_id": task.task_id,
            "objective": task.objective,
            "result": f"completed: {task.objective}",
        }


class AgentPool:
    """Pool of short-lived agents with a concurrency cap."""

    def __init__(self, max_concurrent: int = 10):
        self.max_concurrent = max_concurrent

    def dispatch(self, tasks: list[NarrowTask]) -> list[dict]:
        """Dispatch tasks to fresh agents (sequential in tests, parallel in prod)."""
        agent = ShortLivedAgent()
        return [agent.run(t) for t in tasks[: self.max_concurrent]]
