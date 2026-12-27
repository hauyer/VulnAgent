"""Distributed task scheduler.

Dispatches fuzzing tasks across multiple workers via a task queue.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

__all__ = ["TaskStatus", "ScheduledTask", "DistributedScheduler"]


class TaskStatus(Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


@dataclass(frozen=True, slots=True)
class ScheduledTask:
    task_id: str
    worker_id: str
    status: TaskStatus
    target: str


class DistributedScheduler:
    """Schedule tasks across distributed workers."""

    def __init__(self, num_workers: int = 10):
        self.num_workers = num_workers
        self._tasks: list[ScheduledTask] = []

    def dispatch(self, targets: list[str]) -> list[ScheduledTask]:
        """Dispatch fuzzing tasks to workers."""
        results: list[ScheduledTask] = []
        for i, target in enumerate(targets[: self.num_workers]):
            task = ScheduledTask(
                task_id=f"task-{i}",
                worker_id=f"worker-{i % self.num_workers}",
                status=TaskStatus.PENDING,
                target=target,
            )
            results.append(task)
            self._tasks.append(task)
        return results

    def complete(self, task_id: str) -> None:
        """Mark a task as completed."""
        # In a real system this would update the queue
        pass

    def pending_count(self) -> int:
        return sum(1 for t in self._tasks if t.status == TaskStatus.PENDING)
