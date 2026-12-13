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


# ---------------------------------------------------------------------------
# P1-06: two API instances attaching different keys must both survive.
# ---------------------------------------------------------------------------


def _sqlite_pair(tmp_path):
    from vulnagent.bootstrap import build_profile_application
    from vulnagent.settings import Settings

    settings = Settings(
        storage_backend="sqlite",
        sqlite_path=str(tmp_path / "state.db"),
    )
    first = build_profile_application(settings)
    second = build_profile_application(
        Settings(storage_backend="sqlite", sqlite_path=str(tmp_path / "state.db"))
    )
    return settings, first, second


def _sealed_task(orchestrator, task_manager) -> str:
    task = task_manager.create_task(_target(), metadata={"keep": "value"})
    task_manager.update_task(task.task_id, status=TaskStatus.COMPLETED)
    return task.task_id


def test_two_instances_attaching_different_keys_keep_both(tmp_path) -> None:
    _, first, second = _sqlite_pair(tmp_path)
    task_id = _sealed_task(first.orchestrator, first.task_manager)

    first.orchestrator.attach_metadata(task_id, {"origin": "scanner"})
    second.orchestrator.attach_metadata(task_id, {"review": "manual"})

    stored = first.task_manager.get_task(task_id)
    assert stored.metadata == {"keep": "value", "origin": "scanner", "review": "manual"}


def test_lost_update_is_detected_by_compare_and_swap(tmp_path) -> None:
    _, first, second = _sqlite_pair(tmp_path)
    task_id = _sealed_task(first.orchestrator, first.task_manager)
    stale = first.task_manager.get_task(task_id)

    first.orchestrator.attach_metadata(task_id, {"origin": "scanner"})
    cas = second.task_manager.compare_and_swap_metadata(
        task_id,
        expected_updated_at=stale.updated_at,
        metadata={"review": "manual"},
    )

    assert cas is None
    stored = second.task_manager.get_task(task_id)
    assert stored.metadata == {"keep": "value", "origin": "scanner"}


def test_compare_and_swap_rejects_an_unknown_task(tmp_path) -> None:
    _, _, second = _sqlite_pair(tmp_path)
    with pytest.raises(KeyError):
        second.task_manager.compare_and_swap_metadata(
            "missing-task", expected_updated_at=None, metadata={"a": 1},
        )


def test_detach_metadata_keeps_a_concurrent_attach(tmp_path) -> None:
    _, first, second = _sqlite_pair(tmp_path)
    task_id = _sealed_task(first.orchestrator, first.task_manager)
    first.orchestrator.attach_metadata(task_id, {"drop-me": 1, "keep": "value"})

    first.orchestrator.detach_metadata(task_id, ["drop-me"])
    second.orchestrator.attach_metadata(task_id, {"origin": "scanner"})

    stored = first.task_manager.get_task(task_id)
    assert stored.metadata == {"keep": "value", "origin": "scanner"}


def test_conflicting_write_is_retried_after_re_reading(monkeypatch) -> None:
    task_manager, orchestrator = _orchestrator()
    task = task_manager.create_task(_target(), metadata={"keep": "value"})
    task_manager.update_task(task.task_id, status=TaskStatus.COMPLETED)

    real = task_manager.compare_and_swap_metadata
    calls = {"n": 0}

    def flaky(task_id, *, expected_updated_at, metadata=None, remove_keys=()):
        calls["n"] += 1
        if calls["n"] == 1:
            # Simulate another instance committing right before our write.
            task_manager.update_task(task_id, metadata={"concurrent": True})
            return None
        return real(
            task_id, expected_updated_at=expected_updated_at,
            metadata=metadata, remove_keys=remove_keys,
        )

    monkeypatch.setattr(task_manager, "compare_and_swap_metadata", flaky)
    attached = orchestrator.attach_metadata(task.task_id, {"origin": "scanner"})

    assert calls["n"] == 2
    assert attached.metadata == {
        "keep": "value", "concurrent": True, "origin": "scanner",
    }
