"""AUD-02: metadata may only be attached to a sealed (terminal) Task.

``Orchestrator.attach_metadata`` / ``detach_metadata`` replace the former
direct ``update_task(metadata=...)`` bypasses.  A running Task's checkpoint
identity hashes its metadata map, so a mid-run write would make the next
resume fail; the owner must refuse instead of drifting silently.
"""

from __future__ import annotations

import pytest

from vulnagent.contracts import Target, TargetType, TaskStatus
from vulnagent.core.orchestrator import Orchestrator
from vulnagent.core.task_manager import InMemoryTaskManager
from vulnagent.evidence.store import InMemoryEvidenceStore


def _orchestrator() -> tuple[InMemoryTaskManager, Orchestrator]:
    task_manager = InMemoryTaskManager()
    orchestrator = Orchestrator(
        task_manager,
        InMemoryEvidenceStore(),
        runtime=object(),
    )
    return task_manager, orchestrator


def _target() -> Target:
    return Target(target_id="target-1", path="fixture.py", target_type=TargetType.SOURCE)


def test_attach_metadata_refuses_a_running_task() -> None:
    task_manager, orchestrator = _orchestrator()
    task = task_manager.create_task(_target(), metadata={"keep": "value"})

    assert task.status is TaskStatus.CREATED
    with pytest.raises(RuntimeError, match="terminal"):
        orchestrator.attach_metadata(task.task_id, {"added": True})

    # The refused merge must not have changed the stored snapshot.
    assert task_manager.get_task(task.task_id).metadata == {"keep": "value"}


def test_attach_metadata_merges_into_a_terminal_task_and_keeps_existing_keys() -> None:
    task_manager, orchestrator = _orchestrator()
    task = task_manager.create_task(
        _target(),
        metadata={"keep": "value", "count": 2},
    )
    task_manager.update_task(task.task_id, status=TaskStatus.COMPLETED)

    attached = orchestrator.attach_metadata(
        task.task_id, {"origin": "llm_vulnerability_scanner"}
    )

    assert attached.status is TaskStatus.COMPLETED
    assert attached.metadata == {
        "keep": "value",
        "count": 2,
        "origin": "llm_vulnerability_scanner",
    }
    assert task_manager.get_task(task.task_id).metadata == attached.metadata


def test_attach_metadata_raises_key_error_for_an_unknown_task() -> None:
    _, orchestrator = _orchestrator()

    with pytest.raises(KeyError):
        orchestrator.attach_metadata("missing-task", {"added": True})


def test_detach_metadata_removes_only_the_requested_keys() -> None:
    task_manager, orchestrator = _orchestrator()
    task = task_manager.create_task(
        _target(),
        metadata={
            "keep": "value",
            "drop-a": 1,
            "drop-b": 2,
        },
    )
    task_manager.update_task(task.task_id, status=TaskStatus.COMPLETED)

    detached = orchestrator.detach_metadata(task.task_id, ["drop-a", "drop-b"])

    assert detached.status is TaskStatus.COMPLETED
    assert detached.metadata == {"keep": "value"}


def test_detach_metadata_refuses_a_running_task() -> None:
    task_manager, orchestrator = _orchestrator()
    task = task_manager.create_task(_target(), metadata={"keep": "value", "drop-a": 1})

    with pytest.raises(RuntimeError, match="terminal"):
        orchestrator.detach_metadata(task.task_id, ["drop-a"])

    assert task_manager.get_task(task.task_id).metadata == {"keep": "value", "drop-a": 1}
