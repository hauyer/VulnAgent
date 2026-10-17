"""Distributed scheduler tests."""

from __future__ import annotations

from vulnagent.runtime.distributed_scheduler import DistributedScheduler, TaskStatus


class TestDistributedScheduler:
    def test_dispatch_tasks(self) -> None:
        s = DistributedScheduler(num_workers=5)
        tasks = s.dispatch(["target-a", "target-b", "target-c"])
        assert len(tasks) == 3
        assert all(t.status == TaskStatus.PENDING for t in tasks)

    def test_respect_worker_cap(self) -> None:
        s = DistributedScheduler(num_workers=2)
        tasks = s.dispatch(["a", "b", "c", "d", "e"])
        assert len(tasks) == 2

    def test_pending_count(self) -> None:
        s = DistributedScheduler(num_workers=5)
        s.dispatch(["a", "b"])
        assert s.pending_count() == 2
