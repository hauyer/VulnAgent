"""SQLite repository adapter round-trip and restart behavior."""

from datetime import datetime, timedelta, timezone
import asyncio
import hashlib
import json
from pathlib import Path
import sqlite3
import time

import pytest
from fastapi.testclient import TestClient

from vulnagent.api.app import create_app
from vulnagent.automation.cli import run_pipeline
from vulnagent.bootstrap import build_profile_application, build_research_application
from vulnagent.contracts import (
    AgentMessage,
    AgentMessageType,
    AgentResult,
    AnalysisContext,
    Evidence,
    EvidenceType,
    FuzzResult,
    Target,
    TargetType,
    Task,
    TaskStatus,
)
from vulnagent.agent_runtime import AgentRoute, RuntimeState
from vulnagent.agent_runtime.fuzz_recovery import create_fuzz_agent_result_checkpoint
from vulnagent.agents.fuzz_agent import FuzzAgent
from vulnagent.settings import Settings
from vulnagent.storage.sqlite import SQLiteRepository
from vulnagent.core.checkpoint import (
    build_checkpoint_identity,
    component_fingerprint,
    create_task_execution_identity,
    restore_verification_reserve_ms,
    validate_checkpoint_identity,
    validate_task_execution_identity,
    validate_research_budget_snapshots,
)
from vulnagent.research.run_campaign import RunBudget


def test_restore_verification_reserve_charges_downtime_and_rejects_future_anchor() -> None:
    snapshot_at = datetime(2026, 10, 28, 0, 0, tzinfo=timezone.utc)
    evidence = Evidence(
        evidence_id="ev-budget-restore-unit",
        task_id="task-budget-restore-unit",
        evidence_type=EvidenceType.TOOL_RESULT,
        source="research.discovery",
        description="versioned task budget snapshot",
        data={
            "task_budget_snapshot": {
                "schema": "research-task-budget-snapshot/3",
                "snapshot_at": snapshot_at.isoformat(),
                "available": 90.0,
            },
        },
        reliability=0.8,
        created_by="research.discovery",
    )

    restored, recovery = restore_verification_reserve_ms(
        [evidence], 80_000,
        now=snapshot_at + timedelta(seconds=30),
    )
    assert restored == 60_000
    assert recovery["downtime_ms"] == 30_000
    assert recovery["status"] == "adjusted"

    future, future_recovery = restore_verification_reserve_ms(
        [evidence], 80_000,
        now=snapshot_at - timedelta(seconds=1),
    )
    assert future == 0
    assert future_recovery["status"] == "snapshot_time_in_future"


def test_reserve_restore_uses_event_sequence_not_storage_order() -> None:
    computed_at = datetime(2026, 10, 28, 0, 1, tzinfo=timezone.utc)

    def evidence(evidence_id: str, sequence: int, snapshot_at: datetime) -> Evidence:
        return Evidence(
            evidence_id=evidence_id,
            task_id="task-budget-sequence",
            evidence_type=EvidenceType.TOOL_RESULT,
            source="research.discovery",
            description="versioned task budget snapshot",
            data={
                "stage_sequence": sequence,
                "task_budget_snapshot": {
                    "schema": "research-task-budget-snapshot/3",
                    "snapshot_at": snapshot_at.isoformat(),
                    "available": 100.0,
                },
            },
            reliability=0.8,
            created_by="research.discovery",
        )

    first = evidence(
        "ev-z-first", 1, computed_at - timedelta(seconds=50),
    )
    latest = evidence(
        "ev-a-latest", 2, computed_at - timedelta(seconds=5),
    )
    restored, recovery = restore_verification_reserve_ms(
        [latest, first], 100_000, now=computed_at,
    )

    assert restored == 95_000
    assert recovery["snapshot_at"] == latest.data[
        "task_budget_snapshot"
    ]["snapshot_at"]
    assert recovery["downtime_ms"] == 5_000

    duplicated = latest.model_copy(deep=True)
    duplicated.data["stage_sequence"] = 1
    rejected, rejected_recovery = restore_verification_reserve_ms(
        [first, duplicated], 100_000, now=computed_at,
    )
    assert rejected == 0
    assert rejected_recovery["status"] == "discovery_event_sequence_invalid"
    assert rejected_recovery["reason"] == "duplicate"

    gap = latest.model_copy(deep=True)
    gap.data["stage_sequence"] = 3
    rejected_gap, gap_recovery = restore_verification_reserve_ms(
        [first, gap], 100_000, now=computed_at,
    )
    assert rejected_gap == 0
    assert gap_recovery["status"] == "discovery_event_sequence_invalid"
    assert gap_recovery["reason"] == "gap"


def test_sqlite_repository_round_trips_all_aggregate_types(tmp_path: Path) -> None:
    path = tmp_path / "state" / "vulnagent.db"
    first = SQLiteRepository(path)
    task = first.create_task(
        Target(target_id="target", path="sample.py", target_type=TargetType.SOURCE)
    )
    task = first.update_task(
        task.task_id,
        status=TaskStatus.PROFILING,
        metadata={"phase": "started"},
    )
    evidence = Evidence(
        evidence_id="evidence-1",
        task_id=task.task_id,
        evidence_type=EvidenceType.TOOL_RESULT,
        source="test",
        description="durable evidence",
        data={"finding_ids": ["finding-1"]},
        reliability=0.8,
        created_by="test",
    )
    first.save(evidence)
    first.save_context(AnalysisContext(task=task, evidence=[evidence]))

    reopened = SQLiteRepository(path)

    assert reopened.get_task(task.task_id) == task
    assert reopened.list_tasks() == [task]
    assert reopened.get("evidence-1") == evidence
    assert reopened.list_by_task(task.task_id) == [evidence]
    assert reopened.list_by_finding("finding-1") == [evidence]
    restored = reopened.get_context(task.task_id)
    assert restored is not None
    assert restored.task == task
    assert restored.evidence == [evidence]


def test_atomic_context_progress_rolls_back_evidence_when_context_write_fails(
    tmp_path: Path,
) -> None:
    repository = SQLiteRepository(tmp_path / "atomic-progress.db")
    task = repository.create_task(Target(
        target_id="atomic-target",
        path="controlled.c",
        target_type=TargetType.SOURCE,
    ))
    evidence = Evidence(
        evidence_id="ev-atomic-progress",
        task_id=task.task_id,
        evidence_type=EvidenceType.TOOL_RESULT,
        source="research.discovery",
        description="progress event",
        data={"stage": "longhaul_checkpoint", "state": "chunk_boundary"},
        reliability=0.8,
        created_by="research.discovery",
    )
    context = AnalysisContext(task=task, evidence=[evidence])
    with repository._connect() as connection:
        connection.execute(
            """
            CREATE TRIGGER reject_context_checkpoint
            BEFORE INSERT ON contexts
            BEGIN
                SELECT RAISE(ABORT, 'synthetic context checkpoint failure');
            END;
            """,
        )

    with pytest.raises(
        sqlite3.IntegrityError,
        match="synthetic context checkpoint failure",
    ):
        repository.save_context_with_evidence(context)

    assert repository.get(evidence.evidence_id) is None
    assert repository.get_context(task.task_id) is None


def test_atomic_task_transition_rolls_back_status_and_evidence_on_context_failure(
    tmp_path: Path,
) -> None:
    repository = SQLiteRepository(tmp_path / "atomic-task-transition.db")
    task = repository.create_task(Target(
        target_id="atomic-transition-target",
        path="controlled.c",
        target_type=TargetType.SOURCE,
    ))
    evidence = Evidence(
        evidence_id="ev-atomic-task-transition",
        task_id=task.task_id,
        evidence_type=EvidenceType.TOOL_RESULT,
        source="research.discovery",
        description="status transition progress",
        data={"stage": "research_turn_action_started"},
        reliability=0.8,
        created_by="research.discovery",
    )
    context = AnalysisContext(task=task, evidence=[evidence])
    with repository._connect() as connection:
        connection.execute(
            """
            CREATE TRIGGER reject_transition_context
            BEFORE INSERT ON contexts
            BEGIN
                SELECT RAISE(ABORT, 'synthetic transition context failure');
            END;
            """,
        )

    with pytest.raises(
        sqlite3.IntegrityError,
        match="synthetic transition context failure",
    ):
        repository.update_task_with_context(
            context,
            status=TaskStatus.PROFILING,
        )

    stored_task = repository.get_task(task.task_id)
    assert stored_task is not None
    assert stored_task.status is TaskStatus.CREATED
    assert repository.get(evidence.evidence_id) is None
    assert repository.get_context(task.task_id) is None


def test_atomic_context_progress_rejects_cross_task_evidence_id_collision(
    tmp_path: Path,
) -> None:
    repository = SQLiteRepository(tmp_path / "cross-task-progress.db")
    first_task = repository.create_task(Target(
        target_id="first-target",
        path="first.c",
        target_type=TargetType.SOURCE,
    ))
    second_task = repository.create_task(Target(
        target_id="second-target",
        path="second.c",
        target_type=TargetType.SOURCE,
    ))
    first_evidence = Evidence(
        evidence_id="ev-global-identity-collision",
        task_id=first_task.task_id,
        evidence_type=EvidenceType.TOOL_RESULT,
        source="test",
        description="first Task evidence",
        data={"value": 1},
        reliability=0.8,
        created_by="test",
    )
    second_evidence = first_evidence.model_copy(update={
        "task_id": second_task.task_id,
        "description": "second Task evidence",
        "data": {"value": 2},
    })
    repository.save_context_with_evidence(AnalysisContext(
        task=first_task,
        evidence=[first_evidence],
    ))

    with pytest.raises(ValueError, match="is immutable"):
        repository.save_context_with_evidence(AnalysisContext(
            task=second_task,
            evidence=[second_evidence],
        ))

    assert repository.get(first_evidence.evidence_id) == first_evidence
    assert repository.get_context(first_task.task_id) is not None
    assert repository.get_context(second_task.task_id) is None


def test_sqlite_evidence_id_cannot_be_reused_for_different_content(
    tmp_path: Path,
) -> None:
    repository = SQLiteRepository(tmp_path / "immutable-evidence.db")
    task = repository.create_task(Target(
        target_id="immutable-target",
        path="sample.c",
        target_type=TargetType.SOURCE,
    ))
    original = Evidence(
        evidence_id="ev-immutable-sqlite",
        task_id=task.task_id,
        evidence_type=EvidenceType.TOOL_RESULT,
        source="test",
        description="sealed evidence",
        data={"value": 1},
        reliability=0.8,
        created_by="test",
    )
    repository.save(original)
    changed = original.model_copy(update={"data": {"value": 2}})

    with pytest.raises(ValueError, match="is immutable"):
        repository.save(changed)

    assert repository.get(original.evidence_id) == original


def test_expired_task_execution_identity_remains_valid_for_finalization() -> None:
    started = datetime.now(timezone.utc) - timedelta(minutes=2)
    identity = {
        "schema": "task-execution/2",
        "task_id": "expired-task",
        "run_id": "a" * 20,
        "budget_source": "time_budget_seconds",
        "requested_budget_seconds": 60,
        "started_at": started.isoformat(),
        "deadline_at": (started + timedelta(seconds=60)).isoformat(),
    }

    assert validate_task_execution_identity(
        identity, task_id="expired-task",
    ) == []


@pytest.mark.asyncio
async def test_profile_services_restore_completed_context_after_restart(
    tmp_path: Path,
    monkeypatch,
) -> None:
    database = tmp_path / "vulnagent.db"
    settings = Settings(
        vulnagent_profile="mock",
        storage_backend="sqlite",
        sqlite_path=str(database),
    )
    checkpoint_snapshots: list[tuple[str, int, int]] = []
    persisted_evidence_ids: set[str] = set()
    original_atomic_save = SQLiteRepository.save_context_with_evidence

    def capture_atomic_save(repository, context, *, lease=None):
        checkpoint_snapshots.append((
            context.task.status.value,
            len(context.messages),
            len(context.evidence),
        ))
        snapshot = original_atomic_save(repository, context, lease=lease)
        persisted_evidence_ids.update(
            item.evidence_id for item in repository.list_by_task(
                context.task.task_id,
            )
        )
        context_evidence_ids = {item.evidence_id for item in snapshot.evidence}
        assert context_evidence_ids <= persisted_evidence_ids
        return snapshot

    monkeypatch.setattr(
        SQLiteRepository, "save_context_with_evidence", capture_atomic_save,
    )

    first = build_profile_application(settings)
    task = first.task_manager.create_task(
        Target(
            target_id="restart-target",
            path="controlled.py",
            target_type=TargetType.SOURCE,
        )
    )
    completed = await first.orchestrator.run(task.task_id)
    assert completed.task.status is TaskStatus.COMPLETED
    runtime_checkpoint = completed.metadata["runtime_checkpoint"]
    assert runtime_checkpoint["schema"] == "agent-runtime-stage/1"
    assert runtime_checkpoint["phase"] == "ready"
    assert runtime_checkpoint["route_history"]
    assert runtime_checkpoint["step_count"] == len(
        runtime_checkpoint["route_history"]
    )
    assert len(checkpoint_snapshots) > 2
    assert any(message_count > 0 for _, message_count, _ in checkpoint_snapshots)
    assert any(status not in {"completed", "failed"} for status, _, _ in checkpoint_snapshots)

    reopened = build_profile_application(settings)
    restored_task = reopened.task_manager.get_task(task.task_id)
    restored_context = reopened.orchestrator.get_context(task.task_id)

    assert restored_task is not None
    assert restored_task.status is TaskStatus.COMPLETED
    assert restored_context is not None
    assert restored_context.findings
    assert restored_context.reports
    assert restored_context.metadata["runtime_checkpoint"] == runtime_checkpoint
    assert reopened.evidence_store.list_by_task(task.task_id)

    with TestClient(create_app(settings=settings, services=reopened)) as client:
        report_response = client.get(f"/api/tasks/{task.task_id}/report")
        evidence_response = client.get(f"/api/tasks/{task.task_id}/evidence")
    assert report_response.status_code == 200
    assert report_response.json()["content"]["task"]["status"] == "completed"
    assert evidence_response.status_code == 200
    assert {item["evidence_id"] for item in evidence_response.json()} == {
        item.evidence_id for item in restored_context.evidence
    }


def test_unknown_storage_backend_is_rejected() -> None:
    with pytest.raises(ValueError, match="Unsupported STORAGE_BACKEND"):
        build_profile_application(
            Settings(vulnagent_profile="mock", storage_backend="remote-magic")
        )


def test_sqlite_task_lease_is_exclusive_and_expired_owner_can_be_replaced(
    tmp_path: Path,
) -> None:
    database = tmp_path / "lease.db"
    first = SQLiteRepository(database)
    second = SQLiteRepository(database)
    task = first.create_task(
        Target(target_id="lease-target", path="unused.py", target_type=TargetType.SOURCE)
    )

    assert first.acquire_task_lease(task.task_id, "owner-a", lease_seconds=0.05)
    assert not second.acquire_task_lease(task.task_id, "owner-b", lease_seconds=0.05)
    time.sleep(0.08)
    assert second.acquire_task_lease(task.task_id, "owner-b", lease_seconds=1.0)
    assert not first.refresh_task_lease(task.task_id, "owner-a", lease_seconds=1.0)
    assert not first.release_task_lease(task.task_id, "owner-a")
    assert second.release_task_lease(task.task_id, "owner-b")


# --------------------------------------------------------------------------- #
# P0-05: generation-bound leases keep a superseded writer from committing
# --------------------------------------------------------------------------- #
def _lease_task(repository: SQLiteRepository) -> Task:
    return repository.create_task(
        Target(target_id="fenced-target", path="unused.py",
               target_type=TargetType.SOURCE)
    )


def _clock_pair(*repositories: SQLiteRepository) -> list[float]:
    now = [1000.0]
    for repository in repositories:
        repository._clock = lambda: now[0]
    return now


def test_expired_writer_cannot_overwrite_new_owner(tmp_path: Path) -> None:
    from vulnagent.contracts import TaskLeaseLostError

    database = tmp_path / "fenced.db"
    first = SQLiteRepository(database)
    second = SQLiteRepository(database)
    now = _clock_pair(first, second)
    task = _lease_task(first)

    lease_a = first.acquire_write_lease(task.task_id, "owner-a", lease_seconds=10)
    assert lease_a is not None and lease_a.generation == 1
    first.save_owned_context_with_evidence(
        AnalysisContext(task=task, metadata={"version": "A"}), lease=lease_a,
    )

    now[0] += 11
    lease_b = second.acquire_write_lease(task.task_id, "owner-b", lease_seconds=10)
    assert lease_b is not None and lease_b.generation > lease_a.generation
    second.save_owned_context_with_evidence(
        AnalysisContext(task=task, metadata={"version": "B"}), lease=lease_b,
    )

    with pytest.raises(TaskLeaseLostError):
        first.save_owned_context_with_evidence(
            AnalysisContext(task=task, metadata={"version": "A"}), lease=lease_a,
        )

    saved = second.get_context(task.task_id)
    assert saved is not None and saved.metadata["version"] == "B"
    assert first.release_write_lease(lease_a) is False
    assert second.release_write_lease(lease_b) is True


def test_stale_writer_cannot_advance_task_or_overwrite_terminal(tmp_path: Path) -> None:
    from vulnagent.contracts import TaskLeaseLostError

    database = tmp_path / "fenced-stage.db"
    first = SQLiteRepository(database)
    second = SQLiteRepository(database)
    now = _clock_pair(first, second)
    task = _lease_task(first)

    lease_a = first.acquire_write_lease(task.task_id, "owner-a", lease_seconds=10)
    assert lease_a is not None
    now[0] += 11
    lease_b = second.acquire_write_lease(task.task_id, "owner-b", lease_seconds=60)
    assert lease_b is not None

    with pytest.raises(TaskLeaseLostError):
        first.update_task_with_context(
            AnalysisContext(task=task), status=TaskStatus.PROFILING, lease=lease_a,
        )
    with pytest.raises(TaskLeaseLostError):
        first.update_task_with_context(
            AnalysisContext(task=task), status=TaskStatus.FAILED, lease=lease_a,
        )

    stored = second.get_task(task.task_id)
    assert stored is not None and stored.status is TaskStatus.CREATED


def test_same_owner_string_with_old_generation_is_rejected(tmp_path: Path) -> None:
    from vulnagent.contracts import TaskLeaseLostError

    repository = SQLiteRepository(tmp_path / "fenced-same-owner.db")
    now = _clock_pair(repository)
    task = _lease_task(repository)

    first = repository.acquire_write_lease(task.task_id, "same-owner", lease_seconds=10)
    assert first is not None
    assert repository.release_write_lease(first) is True
    second = repository.acquire_write_lease(task.task_id, "same-owner", lease_seconds=10)
    assert second is not None and second.generation == first.generation + 1

    with pytest.raises(TaskLeaseLostError):
        repository.save_owned_context_with_evidence(
            AnalysisContext(task=task), lease=first,
        )
    assert repository.refresh_task_lease(
        task.task_id, "same-owner", lease_seconds=10, generation=first.generation,
    ) is False
    assert repository.refresh_task_lease(
        task.task_id, "same-owner", lease_seconds=10, generation=second.generation,
    ) is True


def test_unleased_write_is_refused_while_another_owner_runs(tmp_path: Path) -> None:
    from vulnagent.contracts import TaskLeaseLostError

    repository = SQLiteRepository(tmp_path / "fenced-unleased.db")
    _clock_pair(repository)
    task = _lease_task(repository)
    assert repository.acquire_write_lease(
        task.task_id, "owner-a", lease_seconds=60) is not None

    with pytest.raises(TaskLeaseLostError):
        repository.save_context_with_evidence(AnalysisContext(task=task))


def test_legacy_single_row_writes_are_fenced_too(tmp_path: Path) -> None:
    """save_context/update_task must not overwrite a live lease owner.

    The atomic bundle APIs were already fenced; these two narrower entry points
    used to write straight through, which let an unleased instance replace the
    active owner's Task and Context.
    """

    from vulnagent.contracts import TaskLeaseLostError

    first = SQLiteRepository(tmp_path / "fenced-legacy.db")
    second = SQLiteRepository(tmp_path / "fenced-legacy.db")
    _clock_pair(first)
    task = _lease_task(first)
    lease = second.acquire_write_lease(task.task_id, "owner-b", lease_seconds=60)
    assert lease is not None

    with pytest.raises(TaskLeaseLostError):
        first.save_context(AnalysisContext(task=task, metadata={"version": "A"}))
    with pytest.raises(TaskLeaseLostError):
        first.update_task(task.task_id, metadata={"version": "A"})
    with pytest.raises(TaskLeaseLostError):
        first.replace_metadata(task.task_id, {"version": "A"})

    # The owner can still write, and its own credential keeps working.
    stored = second.save_context(
        AnalysisContext(task=task, metadata={"version": "B"}), lease=lease)
    assert stored.metadata["version"] == "B"
    assert second.update_task(
        task.task_id, metadata={"phase": "owner"}, lease=lease).metadata["phase"] == "owner"


def test_lease_task_identity_cannot_be_swapped(tmp_path: Path) -> None:
    from vulnagent.contracts import TaskLease, TaskLeaseLostError

    repository = SQLiteRepository(tmp_path / "fenced-identity.db")
    _clock_pair(repository)
    task = _lease_task(repository)
    other = _lease_task(repository)
    lease = repository.acquire_write_lease(task.task_id, "owner-a", lease_seconds=60)
    assert lease is not None

    borrowed = TaskLease(task_id=other.task_id, owner_id=lease.owner_id,
                         generation=lease.generation)
    with pytest.raises(TaskLeaseLostError):
        repository.save_owned_context_with_evidence(
            AnalysisContext(task=other), lease=borrowed,
        )


def test_old_database_is_migrated_once_with_a_generation_column(tmp_path: Path) -> None:
    database = tmp_path / "legacy-lease.db"
    connection = sqlite3.connect(database)
    connection.executescript(
        """
        CREATE TABLE task_leases (
            task_id TEXT PRIMARY KEY,
            owner_id TEXT NOT NULL,
            lease_until REAL NOT NULL
        );
        INSERT INTO task_leases(task_id, owner_id, lease_until)
        VALUES ('legacy-task', 'owner-old', 0.0);
        """
    )
    connection.commit()
    connection.close()

    first = SQLiteRepository(database)
    second = SQLiteRepository(database)
    now = _clock_pair(first, second)
    _ = now

    with first._connect() as connection:
        columns = [row[1] for row in connection.execute("PRAGMA table_info(task_leases)")]
    assert columns.count("generation") == 1

    lease = first.acquire_write_lease("legacy-task", "owner-new", lease_seconds=30)
    assert lease is not None and lease.generation == 1


def test_lease_expiry_within_a_write_is_rolled_back(tmp_path: Path) -> None:
    """The second ownership check must roll the whole write back."""
    from vulnagent.contracts import TaskLeaseLostError

    repository = SQLiteRepository(tmp_path / "fenced-midwrite.db")
    now = _clock_pair(repository)
    task = _lease_task(repository)
    lease = repository.acquire_write_lease(task.task_id, "owner-a", lease_seconds=10)
    assert lease is not None

    original = repository._write_context_bundle

    def expire_then_write(connection, snapshot):
        original(connection, snapshot)
        # simulate a long write during which the lease expired
        now[0] += 11

    repository._write_context_bundle = expire_then_write
    try:
        with pytest.raises(TaskLeaseLostError):
            repository.save_owned_context_with_evidence(
                AnalysisContext(task=task, metadata={"version": "expired"}),
                lease=lease,
            )
    finally:
        repository._write_context_bundle = original

    assert repository.get_context(task.task_id) is None


@pytest.mark.asyncio
async def test_profile_services_resume_only_from_matching_ready_checkpoint(
    tmp_path: Path,
    monkeypatch,
) -> None:
    monkeypatch.setattr(
        "vulnagent.core.checkpoint._application_code_tree_hash",
        lambda: "synthetic-code-tree",
    )
    database = tmp_path / "resume.db"
    target_root = tmp_path / "source"
    target_root.mkdir()
    (target_root / "sample.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
    settings = Settings(
        vulnagent_profile="mock",
        storage_backend="sqlite",
        sqlite_path=str(database),
    )
    first = build_profile_application(settings)
    task = first.task_manager.create_task(
        Target(
            target_id="resume-target",
            path=str(target_root),
            target_type=TargetType.SOURCE,
        )
    )
    task = first.task_manager.update_task(task.task_id, status=TaskStatus.PLANNING)
    context = AnalysisContext(task=task)
    context.metadata["task_execution"] = create_task_execution_identity(task)
    context.metadata["checkpoint_identity"] = build_checkpoint_identity(
        task, first.orchestrator.runtime,
        execution_identity=context.metadata["task_execution"],
    )
    state = RuntimeState(
        task_id=task.task_id,
        current_agent=AgentRoute.PLANNER.value,
        next_agent=None,
        step_count=1,
        route_history=[AgentRoute.PLANNER.value],
        messages=[],
        pending_actions=[],
        completed_agents=[first.orchestrator.runtime._agents[AgentRoute.PLANNER.value].name],
        runtime_metadata={},
    )
    first.orchestrator.runtime._persist_runtime_checkpoint(
        context, state, phase="ready", route=AgentRoute.PLANNER,
    )

    restarted = build_profile_application(settings)
    resumed = await restarted.orchestrator.run(task.task_id)

    assert resumed.task.status is TaskStatus.COMPLETED
    assert resumed.metadata["resume_count"] == 1
    assert resumed.metadata["last_recovery"]["status"] == "resumed"
    assert resumed.metadata["runtime_checkpoint"]["route_history"][0] == "planner"
    assert "source_analysis" in resumed.metadata["runtime_checkpoint"]["route_history"]
    assert resumed.reports


@pytest.mark.asyncio
async def test_profile_services_reject_ready_cursor_that_marks_future_agent_complete(
    tmp_path: Path,
    monkeypatch,
) -> None:
    monkeypatch.setattr(
        "vulnagent.core.checkpoint._application_code_tree_hash",
        lambda: "synthetic-code-tree",
    )
    database = tmp_path / "resume-cursor-corrupt.db"
    target_root = tmp_path / "source-cursor-corrupt"
    target_root.mkdir()
    (target_root / "sample.c").write_text(
        "int main(void) { return 0; }\n", encoding="utf-8",
    )
    settings = Settings(
        vulnagent_profile="mock",
        storage_backend="sqlite",
        sqlite_path=str(database),
    )
    first = build_profile_application(settings)
    task = first.task_manager.create_task(Target(
        target_id="resume-cursor-corrupt-target",
        path=str(target_root),
        target_type=TargetType.SOURCE,
    ))
    task = first.task_manager.update_task(
        task.task_id, status=TaskStatus.PLANNING,
    )
    context = AnalysisContext(task=task)
    context.metadata["task_execution"] = create_task_execution_identity(task)
    context.metadata["checkpoint_identity"] = build_checkpoint_identity(
        task,
        first.orchestrator.runtime,
        execution_identity=context.metadata["task_execution"],
    )
    state = RuntimeState(
        task_id=task.task_id,
        current_agent=AgentRoute.PLANNER.value,
        next_agent=None,
        step_count=1,
        route_history=[AgentRoute.PLANNER.value],
        messages=[],
        pending_actions=[],
        completed_agents=[
            first.orchestrator.runtime._agents[AgentRoute.PLANNER.value].name,
            first.orchestrator.runtime._agents[AgentRoute.REPORT.value].name,
        ],
        runtime_metadata={},
    )
    first.orchestrator.runtime._persist_runtime_checkpoint(
        context, state, phase="ready", route=AgentRoute.PLANNER,
    )
    first.context_repository.save_context(context)

    restarted = build_profile_application(settings)
    with pytest.raises(RuntimeError, match="Runtime checkpoint cursor validation failed"):
        await restarted.orchestrator.run(task.task_id)

    refused = restarted.task_manager.get_task(task.task_id)
    refused_context = restarted.context_repository.get_context(task.task_id)
    assert refused is not None and refused.status is TaskStatus.FAILED
    assert refused_context is not None
    assert refused_context.metadata["termination"]["termination_reason"] == "recovery_refused"
    assert refused_context.metadata["recovery"]["status"] == "refused"
    assert "resume_count" not in refused_context.metadata
    assert refused_context.reports


@pytest.mark.asyncio
async def test_profile_services_refuse_resume_after_target_drift(
    tmp_path: Path,
    monkeypatch,
) -> None:
    monkeypatch.setattr(
        "vulnagent.core.checkpoint._application_code_tree_hash",
        lambda: "synthetic-code-tree",
    )
    database = tmp_path / "resume-drift.db"
    target_root = tmp_path / "source-drift"
    target_root.mkdir()
    target_file = target_root / "sample.c"
    target_file.write_text("int main(void) { return 0; }\n", encoding="utf-8")
    settings = Settings(
        vulnagent_profile="mock",
        storage_backend="sqlite",
        sqlite_path=str(database),
    )
    first = build_profile_application(settings)
    task = first.task_manager.create_task(
        Target(
            target_id="resume-drift-target",
            path=str(target_root),
            target_type=TargetType.SOURCE,
        )
    )
    task = first.task_manager.update_task(task.task_id, status=TaskStatus.PLANNING)
    context = AnalysisContext(task=task)
    context.metadata["task_execution"] = create_task_execution_identity(task)
    context.metadata["checkpoint_identity"] = build_checkpoint_identity(
        task, first.orchestrator.runtime,
        execution_identity=context.metadata["task_execution"],
    )
    state = RuntimeState(
        task_id=task.task_id,
        current_agent=AgentRoute.PLANNER.value,
        next_agent=None,
        step_count=1,
        route_history=[AgentRoute.PLANNER.value],
        messages=[],
        pending_actions=[],
        completed_agents=[first.orchestrator.runtime._agents[AgentRoute.PLANNER.value].name],
        runtime_metadata={},
    )
    first.orchestrator.runtime._persist_runtime_checkpoint(
        context, state, phase="ready", route=AgentRoute.PLANNER,
    )
    target_file.write_text("int main(void) { return 1; }\n", encoding="utf-8")

    restarted = build_profile_application(settings)
    with pytest.raises(RuntimeError, match="identity validation failed"):
        await restarted.orchestrator.run(task.task_id)
    refused = restarted.task_manager.get_task(task.task_id)
    assert refused.status is TaskStatus.FAILED
    refused_context = restarted.context_repository.get_context(task.task_id)
    assert refused_context is not None
    assert refused_context.metadata["termination"]["termination_reason"] == "recovery_refused"
    assert refused_context.reports


@pytest.mark.parametrize(("field", "value", "problem"), [
    ("task_id", "other-task", "task_mismatch"),
    ("run_id", "invalid", "run_id_invalid"),
    ("started_at", "2030-01-01T00:00:00", "timestamp_invalid"),
    ("requested_budget_seconds", 1, "budget_mismatch"),
])
@pytest.mark.asyncio
async def test_profile_services_refuse_resume_with_corrupt_execution_envelope(
    tmp_path: Path,
    monkeypatch,
    field: str,
    value: object,
    problem: str,
) -> None:
    monkeypatch.setattr(
        "vulnagent.core.checkpoint._application_code_tree_hash",
        lambda: "synthetic-code-tree",
    )
    database = tmp_path / "resume-corrupt-envelope.db"
    target_root = tmp_path / "source-corrupt-envelope"
    target_root.mkdir()
    (target_root / "sample.c").write_text(
        "int main(void) { return 0; }\n", encoding="utf-8",
    )
    settings = Settings(
        vulnagent_profile="mock",
        storage_backend="sqlite",
        sqlite_path=str(database),
    )
    first = build_profile_application(settings)
    task = first.task_manager.create_task(Target(
        target_id="resume-corrupt-envelope-target",
        path=str(target_root),
        target_type=TargetType.SOURCE,
        metadata={"time_budget_seconds": 60},
    ))
    task = first.task_manager.update_task(task.task_id, status=TaskStatus.PLANNING)
    context = AnalysisContext(task=task)
    context.metadata["task_execution"] = create_task_execution_identity(task)
    context.metadata["checkpoint_identity"] = build_checkpoint_identity(
        task, first.orchestrator.runtime,
        execution_identity=context.metadata["task_execution"],
    )
    state = RuntimeState(
        task_id=task.task_id,
        current_agent=AgentRoute.PLANNER.value,
        next_agent=None,
        step_count=1,
        route_history=[AgentRoute.PLANNER.value],
        messages=[],
        pending_actions=[],
        completed_agents=[
            first.orchestrator.runtime._agents[AgentRoute.PLANNER.value].name,
        ],
        runtime_metadata={},
    )
    first.orchestrator.runtime._persist_runtime_checkpoint(
        context, state, phase="ready", route=AgentRoute.PLANNER,
    )
    corrupted = dict(context.metadata["task_execution"])
    corrupted[field] = value
    context.metadata["task_execution"] = corrupted
    first.context_repository.save_context(context)

    restarted = build_profile_application(settings)
    with pytest.raises(
        RuntimeError,
        match=f"Task execution identity validation failed.*{problem}",
    ):
        await restarted.orchestrator.run(task.task_id)

    refused = restarted.task_manager.get_task(task.task_id)
    assert refused.status is TaskStatus.FAILED
    refused_context = restarted.context_repository.get_context(task.task_id)
    assert refused_context is not None
    assert refused_context.metadata["termination"]["termination_reason"] == "recovery_refused"
    assert refused_context.reports


@pytest.mark.parametrize("artifact_change", ["modified", "removed"])
@pytest.mark.parametrize("digest_length", [64, 16])
@pytest.mark.asyncio
async def test_profile_services_refuse_resume_when_sealed_evidence_artifact_changes(
    tmp_path: Path,
    monkeypatch,
    artifact_change: str,
    digest_length: int,
) -> None:
    monkeypatch.setattr(
        "vulnagent.core.checkpoint._application_code_tree_hash",
        lambda: "synthetic-code-tree",
    )
    database = tmp_path / f"resume-evidence-{artifact_change}.db"
    target_root = tmp_path / f"source-evidence-{artifact_change}"
    target_root.mkdir()
    (target_root / "sample.c").write_text(
        "int main(void) { return 0; }\n", encoding="utf-8",
    )
    artifact = tmp_path / f"sealed-{artifact_change}.json"
    sealed_bytes = b'{"observation":"original"}\n'
    artifact.write_bytes(sealed_bytes)
    settings = Settings(
        vulnagent_profile="mock",
        storage_backend="sqlite",
        sqlite_path=str(database),
    )
    first = build_profile_application(settings)
    task = first.task_manager.create_task(Target(
        target_id=f"resume-evidence-{artifact_change}-target",
        path=str(target_root),
        target_type=TargetType.SOURCE,
    ))
    task = first.task_manager.update_task(task.task_id, status=TaskStatus.PLANNING)
    context = AnalysisContext(task=task)
    context.metadata["task_execution"] = create_task_execution_identity(task)
    context.metadata["checkpoint_identity"] = build_checkpoint_identity(
        task, first.orchestrator.runtime,
        execution_identity=context.metadata["task_execution"],
    )
    context.evidence.append(Evidence(
        evidence_id=f"sealed-artifact-{artifact_change}",
        task_id=task.task_id,
        evidence_type=EvidenceType.TOOL_RESULT,
        source="test",
        description="sealed checkpoint artifact",
        artifact_path=str(artifact),
        data={
            "artifact_sha256": hashlib.sha256(sealed_bytes).hexdigest()[:digest_length],
        },
        reliability=1.0,
        created_by="test",
    ))
    state = RuntimeState(
        task_id=task.task_id,
        current_agent=AgentRoute.PLANNER.value,
        next_agent=None,
        step_count=1,
        route_history=[AgentRoute.PLANNER.value],
        messages=[],
        pending_actions=[],
        completed_agents=[
            first.orchestrator.runtime._agents[AgentRoute.PLANNER.value].name,
        ],
        runtime_metadata={},
    )
    first.orchestrator.runtime._persist_runtime_checkpoint(
        context, state, phase="ready", route=AgentRoute.PLANNER,
    )
    if artifact_change == "modified":
        artifact.write_bytes(b'{"observation":"changed"}\n')
    else:
        artifact.unlink()

    restarted = build_profile_application(settings)
    with pytest.raises(
        RuntimeError,
        match="Evidence artifact integrity validation failed",
    ):
        await restarted.orchestrator.run(task.task_id)

    refused = restarted.task_manager.get_task(task.task_id)
    refused_context = restarted.context_repository.get_context(task.task_id)
    assert refused is not None and refused.status is TaskStatus.FAILED
    assert refused_context is not None
    assert (
        refused_context.metadata["termination"]["termination_reason"]
        == "recovery_refused"
    )
    assert refused_context.metadata["recovery_context"] == "untrusted_snapshot"
    assert (
        refused_context.metadata["recovery_context_reason"]
        == "evidence_artifact_identity_mismatch"
    )
    assert refused_context.evidence == []
    assert refused_context.reports


@pytest.mark.asyncio
async def test_profile_services_refuse_to_replay_an_in_progress_agent(
    tmp_path: Path,
) -> None:
    database = tmp_path / "resume-in-progress.db"
    settings = Settings(
        vulnagent_profile="mock",
        storage_backend="sqlite",
        sqlite_path=str(database),
    )
    first = build_profile_application(settings)
    task = first.task_manager.create_task(
        Target(
            target_id="resume-in-progress-target",
            path="missing-synthetic-source",
            target_type=TargetType.SOURCE,
        )
    )
    task = first.task_manager.update_task(task.task_id, status=TaskStatus.PLANNING)
    first.context_repository.save_context(AnalysisContext(
        task=task,
        metadata={
            "runtime_checkpoint": {
                "schema": "agent-runtime-stage/1",
                "task_id": task.task_id,
                "phase": "in_progress",
                "route": AgentRoute.PLANNER.value,
            },
        },
    ))

    restarted = build_profile_application(settings)
    with pytest.raises(RuntimeError, match="not at a completed Agent boundary"):
        await restarted.orchestrator.run(task.task_id)
    refused = restarted.task_manager.get_task(task.task_id)
    assert refused.status is TaskStatus.FAILED
    refused_context = restarted.context_repository.get_context(task.task_id)
    assert refused_context is not None
    assert refused_context.metadata["recovery"] == {
        "status": "refused",
        "reason": "recovery_validation_failed",
        "failure_type": "RuntimeError",
    }
    assert refused_context.metadata["termination"]["termination_reason"] == "recovery_refused"
    assert refused_context.reports
    assert "resume_count" not in refused_context.metadata


@pytest.mark.asyncio
async def test_research_task_can_resume_after_completed_fuzz_boundary(
    tmp_path: Path,
    monkeypatch,
) -> None:
    monkeypatch.setattr(
        "vulnagent.core.checkpoint._application_code_tree_hash",
        lambda: "synthetic-code-tree",
    )
    database = tmp_path / "research-resume.db"
    target_root = tmp_path / "research-target"
    target_root.mkdir()
    (target_root / "sample.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
    settings = Settings(
        vulnagent_profile="research",
        storage_backend="sqlite",
        sqlite_path=str(database),
        llm_provider="mock",
        reasoner_provider="mock",
    )
    first = build_research_application(settings=settings)
    task = first.task_manager.create_task(Target(
        target_id="research-resume-target",
        path=str(target_root),
        target_type=TargetType.PROJECT,
        metadata={
            "analysis_mode": "research",
            "execute": False,
            "fuzz_authorized": False,
        },
    ))
    task = first.task_manager.update_task(task.task_id, status=TaskStatus.DYNAMIC_TESTING)
    context = AnalysisContext(task=task)
    context.metadata["task_execution"] = create_task_execution_identity(task)
    context.metadata["checkpoint_identity"] = build_checkpoint_identity(
        task, first.orchestrator.runtime,
        execution_identity=context.metadata["task_execution"],
    )
    context.metadata["verification_reserve_ms"] = 80_000
    snapshot_at = datetime.now(timezone.utc) - timedelta(seconds=30)
    budget_evidence = Evidence(
        evidence_id="ev-research-resume-budget",
        task_id=task.task_id,
        evidence_type=EvidenceType.TOOL_RESULT,
        source="research.discovery",
        description="persisted whole-Task budget projection",
        data={
            "run_id": context.metadata["task_execution"]["run_id"],
            "task_budget_snapshot": {
                "schema": "research-task-budget-snapshot/3",
                "task_id": task.task_id,
                "task_run_id": context.metadata["task_execution"]["run_id"],
                "task_execution_identity_status": "verified",
                "task_deadline_at": None,
                "requested_task_budget_seconds": None,
                "wall_cap": 100.0,
                "wall_seconds": 10.0,
                "elapsed_wall_seconds": 10.0,
                "available": 90.0,
                "committed_reserved": 0.0,
                "reserved": {},
                "snapshot_at": snapshot_at.isoformat(),
                "probes": 0,
                "executions": 0,
                "llm_calls": 0,
                "crashes": 0,
                "skipped_by_negative_memory": 0,
                "stage_wall": {},
                "stage_calls": {},
                "stage_tokens": {},
                "stage_tokens_unknown": [],
            },
        },
        reliability=0.8,
        created_by="research.discovery",
    )
    context.evidence.append(budget_evidence)
    first.evidence_store.save(budget_evidence)
    state = RuntimeState(
        task_id=task.task_id,
        current_agent=AgentRoute.FUZZ.value,
        next_agent=None,
        step_count=1,
        route_history=[AgentRoute.FUZZ.value],
        messages=[],
        pending_actions=[],
        completed_agents=[first.orchestrator.runtime._agents[AgentRoute.FUZZ.value].name],
        runtime_metadata={},
    )
    first.orchestrator.runtime._persist_runtime_checkpoint(
        context, state, phase="ready", route=AgentRoute.FUZZ,
    )

    monkeypatch.setattr(
        "vulnagent.automation.cli.get_settings",
        lambda: settings,
    )
    export_dir = tmp_path / "cli-resumed-task"
    exit_code = await asyncio.to_thread(
        run_pipeline,
        ["--resume-task-id", task.task_id, "--out", str(export_dir)],
    )
    restarted = build_research_application(settings=settings)
    resumed = restarted.context_repository.get_context(task.task_id)

    assert exit_code == 0
    assert resumed is not None
    assert resumed.task.status is TaskStatus.COMPLETED
    assert resumed.metadata["last_recovery"]["route"] == "fuzz"
    assert resumed.metadata["runtime_checkpoint"]["route_history"][0] == "fuzz"
    assert "verification" in resumed.metadata["runtime_checkpoint"]["route_history"]
    assert 50_000 < resumed.metadata["verification_reserve_ms"] < 80_000
    assert (
        resumed.metadata["verification_budget_recovery"]["applied_reserve_ms"]
        == resumed.metadata["verification_reserve_ms"]
    )
    assert resumed.reports
    exported_task = json.loads((export_dir / "task.json").read_text(encoding="utf-8"))
    exported_verdict = json.loads(
        (export_dir / "verdict.json").read_text(encoding="utf-8")
    )
    export_manifest = json.loads(
        (export_dir / "export_manifest.json").read_text(encoding="utf-8")
    )
    assert exported_task["task_id"] == task.task_id
    assert exported_verdict["task_id"] == task.task_id
    assert exported_verdict["target"] == str(target_root)
    assert export_manifest["identity"]["task_id"] == task.task_id
    assert export_manifest["kind"] == "research_task"


@pytest.mark.parametrize(
    (
        "omit_context_evidence", "snapshot_schema", "snapshot_overrides",
        "verification_reserve_ms", "expected_error",
    ),
    [
        (
            False, 2, {}, None,
            "Research budget snapshot validation failed.*available_budget_inconsistent",
        ),
        (
            True, 2, {}, None,
            "Research Evidence repository and Context ledger differ",
        ),
        (
            False, 3,
            {
                "available": 59.0,
                "snapshot_at": datetime.now(timezone.utc).isoformat(),
                "reserved": {"verify": 5.0},
            },
            None,
            "Research budget snapshot validation failed.*reserved_total_inconsistent",
        ),
        (
            False, 3,
            {
                "available": 59.0,
                "snapshot_at": datetime.now(timezone.utc).isoformat(),
                "reserved": {},
            },
            60_000,
            "Research budget snapshot validation failed.*verification_reserve_exceeds_last_snapshot",
        ),
        (
            False, 3,
            {
                "available": 59.0,
                "snapshot_at": (
                    datetime.now(timezone.utc) + timedelta(days=1)
                ).isoformat(),
                "reserved": {},
            },
            None,
            "Research budget snapshot validation failed.*snapshot_time_in_future",
        ),
        (
            False, 3,
            {
                "available": 60.0,
                "snapshot_at": datetime.now(timezone.utc).isoformat(),
                "resume_state": {
                    "elapsed_before_resume_seconds": 1.0,
                    "wall_seconds_before_resume": 1.0,
                    "spent_seconds_before_resume": 0.0,
                },
            },
            None,
            "Research budget snapshot validation failed.*resume_spend_understates_history",
        ),
    ],
)
@pytest.mark.asyncio
async def test_research_resume_refuses_inconsistent_discovery_budget_ledger(
    tmp_path: Path,
    monkeypatch,
    omit_context_evidence: bool,
    snapshot_schema: int,
    snapshot_overrides: dict[str, object],
    verification_reserve_ms: int | None,
    expected_error: str,
) -> None:
    """A saved READY Agent boundary cannot bypass a corrupt Discovery ledger."""
    monkeypatch.setattr(
        "vulnagent.core.checkpoint._application_code_tree_hash",
        lambda: "synthetic-code-tree",
    )
    database = tmp_path / "research-resume-budget-corrupt.db"
    target_root = tmp_path / "research-budget-target"
    target_root.mkdir()
    (target_root / "sample.c").write_text(
        "int main(void) { return 0; }\n", encoding="utf-8",
    )
    settings = Settings(
        vulnagent_profile="research",
        storage_backend="sqlite",
        sqlite_path=str(database),
        llm_provider="mock",
        reasoner_provider="mock",
    )
    first = build_research_application(settings=settings)
    task = first.task_manager.create_task(Target(
        target_id="research-budget-resume-target",
        path=str(target_root),
        target_type=TargetType.PROJECT,
        metadata={
            "analysis_mode": "research",
            "execute": False,
            "fuzz_authorized": False,
            "time_budget_seconds": 60,
        },
    ))
    task = first.task_manager.update_task(
        task.task_id, status=TaskStatus.DYNAMIC_TESTING,
    )
    context = AnalysisContext(task=task)
    execution_identity = create_task_execution_identity(task)
    context.metadata["task_execution"] = execution_identity
    context.metadata["checkpoint_identity"] = build_checkpoint_identity(
        task, first.orchestrator.runtime,
        execution_identity=execution_identity,
    )
    if verification_reserve_ms is not None:
        context.metadata["verification_reserve_ms"] = verification_reserve_ms
    evidence = Evidence(
        evidence_id="ev-research-budget-corrupt",
        task_id=task.task_id,
        evidence_type=EvidenceType.TOOL_RESULT,
        source="research.discovery",
        description="persisted whole-Task budget projection",
        data={
            "run_id": execution_identity["run_id"],
            "task_budget_snapshot": {
                "schema": f"research-task-budget-snapshot/{snapshot_schema}",
                "task_id": task.task_id,
                "task_run_id": execution_identity["run_id"],
                "task_execution_identity_status": "verified",
                "task_deadline_at": execution_identity["deadline_at"],
                "requested_task_budget_seconds": 60,
                "wall_cap": 60.0,
                "wall_seconds": 1.0,
                "elapsed_wall_seconds": 1.0,
                "available": 60.0,
                "committed_reserved": 0.0,
                "probes": 0,
                "executions": 0,
                "llm_calls": 0,
                "crashes": 0,
                "skipped_by_negative_memory": 0,
                "stage_wall": {},
                "stage_calls": {},
                "stage_tokens": {},
                "stage_tokens_unknown": [],
                **snapshot_overrides,
            },
        },
        reliability=0.8,
        created_by="research.discovery",
    )
    if not omit_context_evidence:
        context.evidence.append(evidence)
    first.evidence_store.save(evidence)
    state = RuntimeState(
        task_id=task.task_id,
        current_agent=AgentRoute.FUZZ.value,
        next_agent=None,
        step_count=1,
        route_history=[AgentRoute.FUZZ.value],
        messages=[],
        pending_actions=[],
        completed_agents=[first.orchestrator.runtime._agents[AgentRoute.FUZZ.value].name],
        runtime_metadata={},
    )
    first.orchestrator.runtime._persist_runtime_checkpoint(
        context, state, phase="ready", route=AgentRoute.FUZZ,
    )

    restarted = build_research_application(settings=settings)
    with pytest.raises(
        RuntimeError,
        match=expected_error,
    ):
        await restarted.orchestrator.run(task.task_id)

    refused = restarted.task_manager.get_task(task.task_id)
    refused_context = restarted.context_repository.get_context(task.task_id)
    assert refused is not None and refused.status is TaskStatus.FAILED
    assert refused_context is not None
    assert refused_context.metadata["termination"]["termination_reason"] == "recovery_refused"
    assert refused_context.metadata["recovery"]["status"] == "refused"
    assert "resume_count" not in refused_context.metadata
    assert refused_context.reports


def test_research_budget_snapshot_validator_accepts_consistent_ledger() -> None:
    """The recovery gate accepts a sound budget ledger without a Task replay."""
    task_id = "task-budget-valid"
    run_id = "0123456789abcdef0123"
    started = datetime.now(timezone.utc)
    deadline = started + timedelta(seconds=60)
    execution_identity = {
        "schema": "task-execution/2",
        "task_id": task_id,
        "run_id": run_id,
        "requested_budget_seconds": 60,
        "deadline_at": deadline.isoformat(),
    }

    def evidence(
        evidence_id: str,
        wall: float,
        sequence: int | None = None,
    ) -> Evidence:
        elapsed = wall
        data = {
            "run_id": run_id,
            "task_budget_snapshot": {
                "schema": "research-task-budget-snapshot/2",
                "task_id": task_id,
                "task_run_id": run_id,
                "task_execution_identity_status": "verified",
                "task_deadline_at": deadline.isoformat(),
                "requested_task_budget_seconds": 60,
                "wall_cap": 60.0,
                "wall_seconds": wall,
                "elapsed_wall_seconds": elapsed,
                "available": 60.0 - wall,
                "committed_reserved": 0.0,
                "probes": 1,
                "executions": 0,
                "llm_calls": 0,
                "crashes": 0,
                "skipped_by_negative_memory": 0,
                "stage_wall": {"probe": wall},
                "stage_calls": {"probe": 1},
                "stage_tokens": {},
                "stage_tokens_unknown": [],
            },
        }
        if sequence is not None:
            data["stage_sequence"] = sequence
        return Evidence(
            evidence_id=evidence_id,
            task_id=task_id,
            evidence_type=EvidenceType.TOOL_RESULT,
            source="research.discovery",
            description="budget projection",
            data=data,
            reliability=0.8,
            created_by="research.discovery",
        )

    first_evidence = evidence("first", 1.0)
    second_evidence = evidence("second", 2.0)
    assert validate_research_budget_snapshots(
        [first_evidence, second_evidence],
        execution_identity,
        task_id=task_id,
    ) == []

    sequenced_first = evidence("z-first", 1.0, sequence=1)
    sequenced_second = evidence("a-second", 2.0, sequence=2)
    assert validate_research_budget_snapshots(
        [sequenced_second, sequenced_first],
        execution_identity,
        task_id=task_id,
    ) == []

    duplicate_sequence = sequenced_second.model_copy(deep=True)
    duplicate_sequence.data["stage_sequence"] = 1
    sequence_problems = validate_research_budget_snapshots(
        [sequenced_first, duplicate_sequence],
        execution_identity,
        task_id=task_id,
    )
    assert sequence_problems == [
        "research_budget_event_sequence_invalid:duplicate",
    ]

    gap_sequence = evidence("missing-second-event", 3.0, sequence=3)
    sequence_problems = validate_research_budget_snapshots(
        [sequenced_first, gap_sequence],
        execution_identity,
        task_id=task_id,
    )
    assert sequence_problems == [
        "research_budget_event_sequence_invalid:gap",
    ]

    regressed = second_evidence.model_copy(deep=True)
    regressed.data["task_budget_snapshot"]["stage_wall"] = {}
    problems = validate_research_budget_snapshots(
        [first_evidence, regressed], execution_identity, task_id=task_id,
    )
    assert any(problem.endswith(":stage_wall_regressed") for problem in problems)


def test_research_budget_snapshot_v3_validates_reservations_and_time() -> None:
    task_id = "task-budget-v3"
    run_id = "0123456789abcdef0123"
    started = datetime.now(timezone.utc)
    deadline = started + timedelta(seconds=60)
    execution_identity = {
        "schema": "task-execution/2",
        "task_id": task_id,
        "run_id": run_id,
        "requested_budget_seconds": 60,
        "deadline_at": deadline.isoformat(),
    }
    budget = RunBudget(wall_cap=60.0)
    budget.book_stage("build", wall_seconds=2.0, calls=1)
    budget.reserve("verify", 10.0)
    snapshot = {
        "schema": "research-task-budget-snapshot/3",
        "task_id": task_id,
        "task_run_id": run_id,
        "task_execution_identity_status": "verified",
        "task_deadline_at": deadline.isoformat(),
        "requested_task_budget_seconds": 60,
        **budget.task_snapshot(),
    }
    item = Evidence(
        evidence_id="budget-v3",
        task_id=task_id,
        evidence_type=EvidenceType.TOOL_RESULT,
        source="research.discovery",
        description="versioned budget projection",
        data={"run_id": run_id, "task_budget_snapshot": snapshot},
        reliability=0.8,
        created_by="research.discovery",
    )
    assert validate_research_budget_snapshots(
        [item], execution_identity, task_id=task_id,
    ) == []

    inconsistent = item.model_copy(deep=True)
    inconsistent.data["task_budget_snapshot"]["reserved"]["verify"] = 1.0
    problems = validate_research_budget_snapshots(
        [inconsistent], execution_identity, task_id=task_id,
    )
    assert any(problem.endswith(":reserved_total_inconsistent") for problem in problems)

    regressed = item.model_copy(deep=True)
    regressed.data["task_budget_snapshot"]["snapshot_at"] = "2000-01-01T00:00:00+00:00"
    problems = validate_research_budget_snapshots(
        [item, regressed], execution_identity, task_id=task_id,
    )
    assert any(problem.endswith(":snapshot_time_regressed") for problem in problems)


def test_research_budget_snapshot_validator_accepts_and_checks_restored_epochs() -> None:
    task_id = "task-budget-resume-epoch"
    run_id = "0123456789abcdef0123"
    started = datetime.now(timezone.utc) - timedelta(seconds=10)
    deadline = started + timedelta(seconds=60)
    execution_identity: dict[str, object] = {
        "schema": "task-execution/2",
        "task_id": task_id,
        "run_id": run_id,
        "requested_budget_seconds": 60,
        "started_at": started.isoformat(),
        "deadline_at": deadline.isoformat(),
    }

    def evidence(evidence_id: str, snapshot: dict[str, object]) -> Evidence:
        return Evidence(
            evidence_id=evidence_id,
            task_id=task_id,
            evidence_type=EvidenceType.TOOL_RESULT,
            source="research.discovery",
            description="restored research budget snapshot",
            data={"run_id": run_id, "task_budget_snapshot": snapshot},
            reliability=0.8,
            created_by="research.discovery",
        )

    budget = RunBudget(wall_cap=60.0)
    budget.book_stage("build", wall_seconds=5.0, calls=1)
    first_snapshot = {
        "schema": "research-task-budget-snapshot/3",
        "task_id": task_id,
        "task_run_id": run_id,
        "task_execution_identity_status": "verified",
        "task_deadline_at": deadline.isoformat(),
        "requested_task_budget_seconds": 60,
        **budget.task_snapshot(),
    }
    first_stamp = datetime.fromisoformat(str(first_snapshot["snapshot_at"]))
    resumed = RunBudget.restore_from_task_snapshot(
        first_snapshot,
        task_id=task_id,
        run_id=run_id,
        execution_identity=execution_identity,
        expected_wall_cap=60.0,
        now=first_stamp + timedelta(seconds=5),
    )
    second_snapshot = {
        "schema": "research-task-budget-snapshot/3",
        "task_id": task_id,
        "task_run_id": run_id,
        "task_execution_identity_status": "verified",
        "task_deadline_at": deadline.isoformat(),
        "requested_task_budget_seconds": 60,
        **resumed.task_snapshot(),
    }
    items = [
        evidence("budget-epoch-first", first_snapshot),
        evidence("budget-epoch-resumed", second_snapshot),
    ]

    assert validate_research_budget_snapshots(
        items, execution_identity, task_id=task_id,
    ) == []

    corrupted = items[1].model_copy(deep=True)
    corrupted.data["task_budget_snapshot"]["resume_state"][
        "spent_seconds_before_resume"
    ] = 0.0
    problems = validate_research_budget_snapshots(
        [items[0], corrupted], execution_identity, task_id=task_id,
    )
    assert any(problem.endswith(":available_budget_inconsistent") for problem in problems)

    # A damaged snapshot can rewrite available to make the accounting equation
    # appear consistent.  The READY recovery gate must independently reject a
    # cumulative charge below the historical elapsed/action-wall baseline.
    forged_but_balanced = items[1].model_copy(deep=True)
    forged_but_balanced.data["task_budget_snapshot"]["resume_state"][
        "spent_seconds_before_resume"
    ] = 0.0
    forged_but_balanced.data["task_budget_snapshot"]["available"] = 60.0
    problems = validate_research_budget_snapshots(
        [items[0], forged_but_balanced], execution_identity, task_id=task_id,
    )
    assert any(
        problem.endswith(":resume_spend_understates_history")
        for problem in problems
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "profile", ["mock", "research", "research_changed_workspace", "research_changed_tokens"],
)
async def test_real_fuzz_agent_receipt_recovers_after_ready_commit_interruption(
    tmp_path: Path,
    monkeypatch,
    profile: str,
) -> None:
    """Resume the receipt actually produced by a formal Task, without replay."""
    monkeypatch.setattr(
        "vulnagent.core.checkpoint._application_code_tree_hash",
        lambda: "synthetic-code-tree",
    )
    calls: list[str] = []
    original_agent_run = FuzzAgent.run

    async def count_fuzz(self, task, context, _calls=calls, _original=original_agent_run):
        _calls.append(task.task_id)
        return await _original(self, task, context)

    monkeypatch.setattr(FuzzAgent, "run", count_fuzz)
    target_root = tmp_path / "source"
    target_root.mkdir()
    (target_root / "sample.h").write_text(
        "int sample_parse(const unsigned char *data, unsigned long size);\n",
        encoding="utf-8",
    )
    (target_root / "sample.c").write_text(
        "int sample_parse(const unsigned char *data, unsigned long size) { return (int)size; }\n",
        encoding="utf-8",
    )
    settings = Settings(
        vulnagent_profile="mock" if profile == "mock" else "research", storage_backend="sqlite",
        sqlite_path=str(tmp_path / "interruption.db"),
        research_workspace_root=str(tmp_path / "workspaces"),
        llm_provider="mock", reasoner_provider="mock",
    )
    first = build_profile_application(settings)
    task = first.task_manager.create_task(Target(
        target_id="actual-receipt-target", path=str(target_root),
        target_type=TargetType.PROJECT,
        metadata={"analysis_mode": "research", "execute": False, "time_budget_seconds": 120},
    ))

    class SimulatedProcessExit(BaseException):
        pass

    original_checkpoint = first.orchestrator.runtime._persist_runtime_checkpoint

    def interrupt_ready(context, state, *, phase, route):
        if phase == "ready" and route is AgentRoute.FUZZ:
            raise SimulatedProcessExit()
        return original_checkpoint(context, state, phase=phase, route=route)

    monkeypatch.setattr(
        first.orchestrator.runtime, "_persist_runtime_checkpoint", interrupt_ready,
    )
    with pytest.raises(SimulatedProcessExit):
        await first.orchestrator.run(task.task_id)

    snapshot = first.context_repository.get_context(task.task_id)
    assert snapshot is not None
    assert snapshot.metadata["runtime_checkpoint"]["phase"] == "in_progress"
    assert snapshot.metadata["runtime_checkpoint"]["route"] == "fuzz"
    assert len([
        item for item in snapshot.evidence
        if item.source == "agent_runtime.fuzz_result_checkpoint"
    ]) == 1
    assert calls == [task.task_id]

    if profile == "research_changed_workspace":
        restart_settings = settings.model_copy(update={
            "research_workspace_root": str(tmp_path / "changed-workspaces"),
        })
    elif profile == "research_changed_tokens":
        restart_settings = settings.model_copy(update={
            "research_action_max_tokens": settings.research_action_max_tokens + 1,
        })
    else:
        restart_settings = settings
    restarted = build_profile_application(restart_settings)
    if profile in {"research_changed_workspace", "research_changed_tokens"}:
        with pytest.raises(RuntimeError, match="identity_mismatch"):
            await restarted.orchestrator.run(task.task_id)
        assert calls == [task.task_id]
        assert restarted.task_manager.get_task(task.task_id).status is TaskStatus.FAILED
        return
    resumed = await restarted.orchestrator.run(task.task_id)
    assert calls == [task.task_id]
    assert resumed.task.status is TaskStatus.COMPLETED
    assert resumed.metadata["last_recovery"]["mode"] == "completed_fuzz_result_receipt"
    assert resumed.metadata["runtime_checkpoint"]["route_history"].count("fuzz") == 1
    assert len([message for message in resumed.messages
                if message.message_type is AgentMessageType.FUZZ_RESULT]) == 1
    assert resumed.reports


def test_research_checkpoint_identity_ignores_only_transient_execution_state(
    tmp_path: Path,
) -> None:
    settings = Settings(
        vulnagent_profile="research", llm_provider="mock", reasoner_provider="mock",
        research_workspace_root=str(tmp_path / "first"),
    )
    first = build_research_application(settings=settings)
    engine = first.orchestrator.runtime._agents["fuzz"].engine
    baseline = component_fingerprint(first.orchestrator.runtime._agents["fuzz"])
    tool = component_fingerprint(first.orchestrator.runtime.tool_registry.get("fuzz.execute"))
    assert baseline["complete"] and tool["complete"]
    engine._cancel_events["synthetic-other-task"] = object()
    engine._active_runners["synthetic-other-task"] = object()
    assert component_fingerprint(first.orchestrator.runtime._agents["fuzz"]) == baseline
    assert component_fingerprint(first.orchestrator.runtime.tool_registry.get("fuzz.execute")) == tool
    engine.workspace_root = tmp_path / "different"
    changed = component_fingerprint(first.orchestrator.runtime._agents["fuzz"])
    assert changed["complete"] and changed["digest"] != baseline["digest"]


def test_checkpoint_identity_tracks_numeric_token_limits_without_credentials() -> None:
    from vulnagent.core.checkpoint import _material

    first = {
        "max_output_tokens": 512,
        "research_budget_tokens": 1000,
        "access_token": "secret-first",
        "api_key": "secret-first",
    }
    encoded, complete = _material(first)
    assert complete
    assert encoded == {"max_output_tokens": 512, "research_budget_tokens": 1000}
    changed_budget = dict(first, max_output_tokens=1024)
    changed_credentials = dict(first, access_token="secret-second", api_key="secret-second")
    assert component_fingerprint(first) != component_fingerprint(changed_budget)
    assert component_fingerprint(first) == component_fingerprint(changed_credentials)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "receipt_damage",
    ["none", "long", "digest", "evidence_ref", "request", "missing", "premerged", "verification"],
)
async def test_orchestrator_recovers_only_durable_completed_fuzz_result(
    tmp_path: Path,
    monkeypatch,
    receipt_damage: str,
) -> None:
    """A valid receipt resumes after Fuzz without executing the engine again."""
    monkeypatch.setattr(
        "vulnagent.core.checkpoint._application_code_tree_hash",
        lambda: "synthetic-code-tree",
    )
    fuzz_calls: list[str] = []

    async def forbidden_fuzz_run(self, task, context):
        fuzz_calls.append(task.task_id)
        raise AssertionError("recovery must not execute FuzzAgent again")

    monkeypatch.setattr(FuzzAgent, "run", forbidden_fuzz_run)
    database = tmp_path / f"fuzz-result-{receipt_damage}.db"
    target_root = tmp_path / "target"
    target_root.mkdir()
    (target_root / "sample.c").write_text(
        "int main(void) { return 0; }\n", encoding="utf-8",
    )
    settings = Settings(
        vulnagent_profile="mock",
        storage_backend="sqlite",
        sqlite_path=str(database),
    )
    first = build_profile_application(settings)
    task = first.task_manager.create_task(Target(
        target_id="sealed-fuzz-target",
        path=str(target_root),
        target_type=TargetType.PROJECT,
    ))
    task = first.task_manager.update_task(
        task.task_id, status=TaskStatus.DYNAMIC_TESTING,
    )
    context = AnalysisContext(task=task)
    context.metadata["task_execution"] = create_task_execution_identity(task)
    run_id = context.metadata["task_execution"]["run_id"]
    context.metadata["checkpoint_identity"] = build_checkpoint_identity(
        task,
        first.orchestrator.runtime,
        execution_identity=context.metadata["task_execution"],
    )
    fuzz_agent = first.orchestrator.runtime._agents[AgentRoute.FUZZ.value]
    context.messages.append(first.orchestrator.runtime._request_message(
        task.task_id, AgentRoute.FUZZ, fuzz_agent.name, context,
    ))
    state = RuntimeState(
        task_id=task.task_id,
        current_agent=None,
        next_agent=None,
        step_count=0,
        route_history=[],
        messages=list(context.messages),
        pending_actions=[],
        completed_agents=[],
        runtime_metadata={},
    )
    first.orchestrator.runtime._persist_runtime_checkpoint(
        context, state, phase="in_progress", route=AgentRoute.FUZZ,
    )
    fuzz_evidence = Evidence(
        evidence_id="ev-sealed-fuzz-result",
        task_id=task.task_id,
        evidence_type=EvidenceType.TOOL_RESULT,
        source="test.completed_fuzz",
        description="Synthetic completed Fuzz result used for recovery acceptance.",
        data={"executed": False, "crashes": 0},
        reliability=0.8,
        created_by="fuzz",
    )
    fuzz_message = AgentMessage(
        message_id="msg-sealed-fuzz-result",
        task_id=task.task_id,
        sender="fuzz",
        receiver="verification",
        message_type=AgentMessageType.FUZZ_RESULT,
        payload=FuzzResult(
            task_id=task.task_id,
            target_id=task.target.target_id,
            evidence=[fuzz_evidence],
            metadata={"synthetic_acceptance": True, "diagnostic": "x" * 8000}
            if receipt_damage == "long" else {"synthetic_acceptance": True},
        ).model_dump(mode="json", exclude={"evidence"}),
        evidence_ids=[fuzz_evidence.evidence_id],
    )
    result = AgentResult(
        agent_name="fuzz",
        messages=[fuzz_message],
        evidence=[fuzz_evidence],
    )
    context.evidence.append(fuzz_evidence)
    first.evidence_store.save(fuzz_evidence)
    if receipt_damage != "missing":
        receipt = create_fuzz_agent_result_checkpoint(
            result,
            run_id=run_id,
            request_id=context.messages[0].message_id,
        )
        if receipt_damage == "digest":
            receipt.data["result_sha256"] = "0" * 64
        elif receipt_damage == "evidence_ref":
            payload = receipt.data["result_payload"]
            payload["evidence_refs"][0]["sha256"] = "0" * 64
            canonical = json.dumps(
                payload,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
                allow_nan=False,
            ).encode("utf-8")
            receipt.data["result_sha256"] = hashlib.sha256(canonical).hexdigest()
        elif receipt_damage == "request":
            receipt.data["request_id"] = "message-different-request"
        elif receipt_damage == "verification":
            payload = receipt.data["result_payload"]
            payload["result"]["verifications"] = [{
                "vulnerability_id": "forged",
                "task_id": task.task_id,
                "status": "confirmed",
                "confidence": 1.0,
                "rationale": "injected confirmation",
            }]
            canonical = json.dumps(
                payload, ensure_ascii=False, sort_keys=True,
                separators=(",", ":"), allow_nan=False,
            ).encode("utf-8")
            receipt.data["result_sha256"] = hashlib.sha256(canonical).hexdigest()
        context.evidence.append(receipt)
        first.evidence_store.save(receipt)
    if receipt_damage == "premerged":
        context.messages.append(fuzz_message)
    first.context_repository.save_context_with_evidence(context)

    restarted = build_profile_application(settings)
    if receipt_damage in {"none", "long"}:
        resumed = await restarted.orchestrator.run(task.task_id)
        assert resumed.task.status is TaskStatus.COMPLETED
        assert resumed.metadata["last_recovery"]["mode"] == (
            "completed_fuzz_result_receipt"
        )
        assert resumed.metadata["last_recovery"]["agent_execution_repeated"] is False
        assert resumed.metadata["runtime_checkpoint"]["route_history"][0] == "fuzz"
        assert any(
            message.message_type is AgentMessageType.FUZZ_RESULT
            for message in resumed.messages
        )
        if receipt_damage == "long":
            restored_message = next(
                message for message in resumed.messages
                if message.message_type is AgentMessageType.FUZZ_RESULT
            )
            # P1-05: the merged fact keeps its full text; only the display
            # projection is bounded. The projection lives in the runtime trace
            # (see tests/unit/test_output_guard.py), not in the Task metadata.
            assert len(
                restored_message.payload["metadata"]["diagnostic"]) == 8000
            restored_receipt = next(
                item for item in resumed.evidence
                if item.source == "agent_runtime.fuzz_result_checkpoint"
            )
            assert len(restored_receipt.data["result_payload"]["result"]["messages"][0]
                       ["payload"]["metadata"]["diagnostic"]) == 8000
    else:
        with pytest.raises(RuntimeError, match="receipt|digest|identity|merged|unauthorized"):
            await restarted.orchestrator.run(task.task_id)
        assert restarted.task_manager.get_task(task.task_id).status is TaskStatus.FAILED
    assert fuzz_calls == []


@pytest.mark.asyncio
async def test_profile_services_expose_refused_recovery_report(
    tmp_path: Path,
) -> None:
    database = tmp_path / "resume-in-progress.db"
    settings = Settings(
        vulnagent_profile="mock",
        storage_backend="sqlite",
        sqlite_path=str(database),
    )
    first = build_profile_application(settings)
    task = first.task_manager.create_task(
        Target(
            target_id="resume-in-progress-target",
            path="missing-synthetic-source",
            target_type=TargetType.SOURCE,
        )
    )
    task = first.task_manager.update_task(task.task_id, status=TaskStatus.PLANNING)
    first.context_repository.save_context(AnalysisContext(
        task=task,
        metadata={
            "runtime_checkpoint": {
                "schema": "agent-runtime-stage/1",
                "task_id": task.task_id,
                "phase": "in_progress",
                "route": AgentRoute.PLANNER.value,
            },
        },
    ))

    restarted = build_profile_application(settings)
    with pytest.raises(RuntimeError, match="not at a completed Agent boundary"):
        await restarted.orchestrator.run(task.task_id)
    refused = restarted.task_manager.get_task(task.task_id)
    assert refused.status is TaskStatus.FAILED
    with TestClient(create_app(settings=settings, services=restarted)) as client:
        response = client.get(f"/api/tasks/{task.task_id}/report")
    assert response.status_code == 200
    assert response.json()["content"]["task"]["status"] == "failed"
    assert response.json()["content"]["risk_summary"]["conclusion"] == "task_failed"
    assert (
        response.json()["content"]["task"]["metadata"]["termination"]
        ["termination_reason"]
        == "recovery_refused"
    )


@pytest.mark.asyncio
async def test_refused_recovery_discards_foreign_task_evidence(
    tmp_path: Path,
) -> None:
    database = tmp_path / "resume-foreign-evidence.db"
    settings = Settings(
        vulnagent_profile="mock",
        storage_backend="sqlite",
        sqlite_path=str(database),
    )
    first = build_profile_application(settings)
    task = first.task_manager.create_task(Target(
        target_id="resume-owner-target",
        path="missing-synthetic-source",
        target_type=TargetType.SOURCE,
    ))
    foreign_task = first.task_manager.create_task(Target(
        target_id="resume-foreign-target",
        path="foreign-synthetic-source",
        target_type=TargetType.SOURCE,
    ))
    task = first.task_manager.update_task(task.task_id, status=TaskStatus.PLANNING)
    foreign_evidence = Evidence(
        evidence_id="ev-foreign-task-record",
        task_id=foreign_task.task_id,
        evidence_type=EvidenceType.TOOL_RESULT,
        source="synthetic-test",
        description="Evidence belongs to another Task",
        data={"stage": "synthetic"},
        reliability=1.0,
        created_by="synthetic-test",
    )
    first.evidence_store.save(foreign_evidence)
    first.context_repository.save_context(AnalysisContext(
        task=task,
        evidence=[foreign_evidence],
        metadata={
            "runtime_checkpoint": {
                "schema": "agent-runtime-stage/1",
                "task_id": task.task_id,
                "phase": "in_progress",
                "route": AgentRoute.PLANNER.value,
            },
        },
    ))

    restarted = build_profile_application(settings)
    with pytest.raises(RuntimeError, match="not at a completed Agent boundary"):
        await restarted.orchestrator.run(task.task_id)

    refused = restarted.task_manager.get_task(task.task_id)
    refused_context = restarted.context_repository.get_context(task.task_id)
    assert refused.status is TaskStatus.FAILED
    assert refused_context is not None
    assert refused_context.metadata["recovery_context"] == "untrusted_snapshot"
    assert refused_context.metadata["recovery_context_reason"] == "evidence_task_identity_mismatch"
    assert refused_context.evidence == []
    assert restarted.evidence_store.list_by_task(task.task_id) == []
    assert restarted.evidence_store.get(foreign_evidence.evidence_id) == foreign_evidence
    with TestClient(create_app(settings=settings, services=restarted)) as client:
        response = client.get(f"/api/tasks/{task.task_id}/report")
    assert response.status_code == 200
    assert response.json()["content"]["evidence"] == []
    assert response.json()["content"]["task"]["status"] == "failed"
    assert response.json()["content"]["risk_summary"]["conclusion"] == "task_failed"


# ---------------------------------------------------------------------------
# AUD-05: resume identity scope
# ---------------------------------------------------------------------------


def _identity_runtime():
    from types import SimpleNamespace

    return SimpleNamespace(
        policy=None,
        router=None,
        supervisor=None,
        llm=None,
        tool_registry=None,
        _agents={},
    )


def _identity_task(
    tmp_path: Path,
    name: str = "identity-target",
    **metadata,
) -> Task:
    root = tmp_path / name
    root.mkdir()
    (root / "sample.c").write_text(
        "int main(void) { return 0; }\n", encoding="utf-8",
    )
    return Task(
        task_id=f"aud05-{name}",
        target=Target(
            target_id="aud05-target",
            path=str(root),
            target_type=TargetType.SOURCE,
            metadata={"analysis_mode": "research"},
        ),
        metadata=dict(metadata),
    )


def test_post_run_metadata_does_not_change_task_spec_hash(
    tmp_path: Path,
    monkeypatch,
) -> None:
    monkeypatch.setattr(
        "vulnagent.core.checkpoint._application_code_tree_hash",
        lambda: "synthetic-code-tree",
    )
    runtime = _identity_runtime()
    task = _identity_task(tmp_path)
    execution = create_task_execution_identity(task)
    before = build_checkpoint_identity(
        task, runtime, execution_identity=execution,
    )
    after_task = task.model_copy(update={"metadata": {
        **task.metadata,
        "run_id": "run-api-after-completion",
        "evidence_grade": "complete",
        "acceptance_batch_ids": ["batch-1"],
        "controlled_poc_bundle_ids": ["bundle-1"],
        "execution_profile": "mock",
    }})
    after = build_checkpoint_identity(
        after_task, runtime, execution_identity=execution,
    )

    assert before["task_spec_hash"] == after["task_spec_hash"]
    assert validate_checkpoint_identity(
        before, after, completed_agents=[], runtime=runtime,
    ) == []


def test_target_path_drift_still_mismatches(
    tmp_path: Path,
    monkeypatch,
) -> None:
    monkeypatch.setattr(
        "vulnagent.core.checkpoint._application_code_tree_hash",
        lambda: "synthetic-code-tree",
    )
    runtime = _identity_runtime()
    task_a = _identity_task(tmp_path, "drift-a")
    task_b = _identity_task(tmp_path, "drift-b")
    (tmp_path / "drift-b" / "extra.c").write_text("int extra;\n", encoding="utf-8")
    execution = create_task_execution_identity(task_a)

    recorded = build_checkpoint_identity(
        task_a, runtime, execution_identity=execution,
    )
    current = build_checkpoint_identity(
        task_b, runtime, execution_identity=execution,
    )
    problems = validate_checkpoint_identity(
        recorded, current, completed_agents=[], runtime=runtime,
    )

    assert "identity_mismatch:task_spec_hash" in problems
    assert "identity_mismatch:target_tree_hash" in problems


def test_analysis_mode_drift_still_mismatches(
    tmp_path: Path,
    monkeypatch,
) -> None:
    monkeypatch.setattr(
        "vulnagent.core.checkpoint._application_code_tree_hash",
        lambda: "synthetic-code-tree",
    )
    runtime = _identity_runtime()
    task = _identity_task(tmp_path, "mode-drift")
    execution = create_task_execution_identity(task)
    recorded = build_checkpoint_identity(
        task, runtime, execution_identity=execution,
    )
    drifted = task.model_copy(update={"target": task.target.model_copy(
        update={"metadata": {
            **task.target.metadata,
            "analysis_mode": "course_task",
        }},
    )})
    current = build_checkpoint_identity(
        drifted, runtime, execution_identity=execution,
    )
    problems = validate_checkpoint_identity(
        recorded, current, completed_agents=[], runtime=runtime,
    )

    assert "identity_mismatch:task_spec_hash" in problems
    assert "identity_mismatch:target_tree_hash" not in problems


def test_unclassified_task_metadata_fails_closed(
    tmp_path: Path,
    monkeypatch,
) -> None:
    monkeypatch.setattr(
        "vulnagent.core.checkpoint._application_code_tree_hash",
        lambda: "synthetic-code-tree",
    )
    runtime = _identity_runtime()
    task = _identity_task(tmp_path, "unclassified")
    task.metadata["unexpected_probe_key"] = "probe"
    execution = create_task_execution_identity(task)
    identity = build_checkpoint_identity(
        task, runtime, execution_identity=execution,
    )

    assert "task_metadata_unclassified:unexpected_probe_key" in identity["problems"]
    problems = validate_checkpoint_identity(
        identity, identity, completed_agents=[], runtime=runtime,
    )
    assert "task_metadata_unclassified:unexpected_probe_key" in problems


def test_missing_target_tree_hash_fails_closed(
    tmp_path: Path,
    monkeypatch,
) -> None:
    monkeypatch.setattr(
        "vulnagent.core.checkpoint._application_code_tree_hash",
        lambda: "synthetic-code-tree",
    )
    runtime = _identity_runtime()
    task = Task(
        task_id="aud05-missing-target",
        target=Target(
            target_id="aud05-missing-target",
            path=str(tmp_path / "missing"),
            target_type=TargetType.SOURCE,
        ),
    )
    execution = create_task_execution_identity(task)
    identity = build_checkpoint_identity(
        task, runtime, execution_identity=execution,
    )

    assert identity["target_tree_hash"] is None
    assert identity["problems"]
    assert "target_identity_FileNotFoundError" in identity["problems"]
    problems = validate_checkpoint_identity(
        identity, identity, completed_agents=[], runtime=runtime,
    )
    assert "identity_mismatch:target_tree_hash" in problems


@pytest.mark.asyncio
async def test_profile_services_resume_after_api_run_id_write(
    tmp_path: Path,
    monkeypatch,
) -> None:
    monkeypatch.setattr(
        "vulnagent.core.checkpoint._application_code_tree_hash",
        lambda: "synthetic-code-tree",
    )
    database = tmp_path / "resume-api-run-id.db"
    target_root = tmp_path / "api-run-id-source"
    target_root.mkdir()
    (target_root / "sample.c").write_text(
        "int main(void) { return 0; }\n", encoding="utf-8",
    )
    settings = Settings(
        vulnagent_profile="mock",
        storage_backend="sqlite",
        sqlite_path=str(database),
    )
    first = build_profile_application(settings)
    task = first.task_manager.create_task(
        Target(
            target_id="api-run-id-target",
            path=str(target_root),
            target_type=TargetType.SOURCE,
        )
    )
    task = first.task_manager.update_task(task.task_id, status=TaskStatus.PLANNING)
    context = AnalysisContext(task=task)
    context.metadata["task_execution"] = create_task_execution_identity(task)
    context.metadata["checkpoint_identity"] = build_checkpoint_identity(
        task, first.orchestrator.runtime,
        execution_identity=context.metadata["task_execution"],
    )
    state = RuntimeState(
        task_id=task.task_id,
        current_agent=AgentRoute.PLANNER.value,
        next_agent=None,
        step_count=1,
        route_history=[AgentRoute.PLANNER.value],
        messages=[],
        pending_actions=[],
        completed_agents=[first.orchestrator.runtime._agents[AgentRoute.PLANNER.value].name],
        runtime_metadata={},
    )
    first.orchestrator.runtime._persist_runtime_checkpoint(
        context, state, phase="ready", route=AgentRoute.PLANNER,
    )
    first.task_manager.update_task(
        task.task_id,
        metadata={"run_id": "run-api-after-completion"},
    )

    restarted = build_profile_application(settings)
    resumed = await restarted.orchestrator.run(task.task_id)

    assert resumed.task.status is TaskStatus.COMPLETED
    assert resumed.metadata["resume_count"] == 1
    assert "source_analysis" in resumed.metadata["runtime_checkpoint"]["route_history"]
    assert resumed.reports


@pytest.mark.asyncio
async def test_profile_services_refuse_cross_profile_resume_on_component_identity(
    tmp_path: Path,
    monkeypatch,
) -> None:
    """AUD-05: dropping execution_profile from task_spec must not allow a
    mock Task to resume under a v03-source assembly.

    The label itself is not hashed, so this test proves the compensating
    control: the runtime / Agent component fingerprints must reject it.
    """
    monkeypatch.setattr(
        "vulnagent.core.checkpoint._application_code_tree_hash",
        lambda: "synthetic-code-tree",
    )
    database = tmp_path / "cross-profile.db"
    target_root = tmp_path / "cross-profile-source"
    target_root.mkdir()
    (target_root / "sample.c").write_text(
        "int main(void) { return 0; }\n", encoding="utf-8",
    )
    mock_settings = Settings(
        vulnagent_profile="mock",
        storage_backend="sqlite",
        sqlite_path=str(database),
    )
    first = build_profile_application(mock_settings)
    task = first.task_manager.create_task(
        Target(
            target_id="cross-profile-target",
            path=str(target_root),
            target_type=TargetType.SOURCE,
        )
    )
    task = first.task_manager.update_task(task.task_id, status=TaskStatus.PLANNING)
    context = AnalysisContext(task=task)
    context.metadata["task_execution"] = create_task_execution_identity(task)
    context.metadata["checkpoint_identity"] = build_checkpoint_identity(
        task, first.orchestrator.runtime,
        execution_identity=context.metadata["task_execution"],
    )
    state = RuntimeState(
        task_id=task.task_id,
        current_agent=AgentRoute.PLANNER.value,
        next_agent=None,
        step_count=1,
        route_history=[AgentRoute.PLANNER.value],
        messages=[],
        pending_actions=[],
        completed_agents=[first.orchestrator.runtime._agents[AgentRoute.PLANNER.value].name],
        runtime_metadata={},
    )
    first.orchestrator.runtime._persist_runtime_checkpoint(
        context, state, phase="ready", route=AgentRoute.PLANNER,
    )

    switched = build_profile_application(
        Settings(
            vulnagent_profile="v03-source",
            storage_backend="sqlite",
            sqlite_path=str(database),
        )
    )
    with pytest.raises(RuntimeError) as excinfo:
        await switched.orchestrator.run(task.task_id)

    message = str(excinfo.value)
    assert "recovery refused" in message
    assert "identity_mismatch:task_spec_hash" not in message
    assert any(
        marker in message
        for marker in (
            "agent_identity_mismatch:",
            "agent_identity_missing:",
            "identity_mismatch:runtime_global_hash",
            "tool_identity_mismatch:",
        )
    ), message
