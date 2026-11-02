"""AUD-02 T9: legacy scanner Task migration and CLI wiring."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import vulnagent.bootstrap as bootstrap
from vulnagent.automation.cli import run_pipeline
from vulnagent.automation.legacy_scan_migration import (
    apply_migration,
    plan_migration,
    rollback_migration,
    verify_migration,
    write_migration_report,
)
from vulnagent.bootstrap import build_profile_application
from vulnagent.contracts import (
    METADATA_LEGACY_BYPASS,
    METADATA_LEGACY_ORIGIN_ADDED,
    METADATA_LIFECYCLE,
    METADATA_LLM_SCAN_ID,
    METADATA_ORIGIN,
    TASK_LIFECYCLE_LEGACY_BYPASS,
    TASK_LIFECYCLE_ORCHESTRATOR,
    TASK_ORIGIN_LLM_VULNERABILITY,
    Target,
    TargetType,
    TaskStatus,
)
from vulnagent.settings import Settings
from vulnagent.utils.ids import new_target_id

LEGACY_METADATA = {"source": TASK_ORIGIN_LLM_VULNERABILITY}
FORMAL_METADATA = {
    METADATA_ORIGIN: TASK_ORIGIN_LLM_VULNERABILITY,
    METADATA_LIFECYCLE: TASK_LIFECYCLE_ORCHESTRATOR,
    METADATA_LLM_SCAN_ID: "scan-1",
}


def _services():
    return build_profile_application(
        Settings(
            _env_file=None,
            vulnagent_profile="mock",
            storage_backend="memory",
            binary_reverse_enabled=False,
        )
    )


def _create_task(services, metadata, status=TaskStatus.COMPLETED):
    task = services.task_manager.create_task(
        Target(
            target_id=new_target_id(),
            path="fixture",
            target_type=TargetType.SOURCE,
        ),
        metadata=dict(metadata),
    )
    if status is not TaskStatus.CREATED:
        services.task_manager.update_task(task.task_id, status=status)
    return services.task_manager.get_task(task.task_id)


def _metadata_snapshot(services) -> dict[str, dict[str, object]]:
    return {
        task.task_id: dict(task.metadata)
        for task in services.task_manager.list_tasks()
    }


def test_dry_run_never_writes_tasks() -> None:
    services = _services()
    legacy = _create_task(services, LEGACY_METADATA)
    formal = _create_task(services, FORMAL_METADATA)
    before = _metadata_snapshot(services)

    plan = plan_migration(services.task_manager.list_tasks())

    assert plan.scanned == 2
    assert plan.eligible == 1
    assert plan.applied == 0
    assert set(plan.task_ids) == {legacy.task_id}
    assert _metadata_snapshot(services) == before
    assert formal.task_id in before


def test_apply_labels_legacy_and_leaves_formal_task_untouched() -> None:
    services = _services()
    legacy = _create_task(services, LEGACY_METADATA)
    formal = _create_task(services, FORMAL_METADATA)
    plan = plan_migration(services.task_manager.list_tasks())

    result = apply_migration(services.orchestrator, services.task_manager, plan)

    assert result.applied == 1
    assert result.skipped_non_terminal == 0
    migrated = services.task_manager.get_task(legacy.task_id)
    assert migrated.metadata[METADATA_ORIGIN] == TASK_ORIGIN_LLM_VULNERABILITY
    assert migrated.metadata[METADATA_LIFECYCLE] == TASK_LIFECYCLE_LEGACY_BYPASS
    assert migrated.metadata[METADATA_LEGACY_BYPASS] is True
    assert migrated.metadata[METADATA_LEGACY_ORIGIN_ADDED] is True
    assert migrated.metadata["source"] == TASK_ORIGIN_LLM_VULNERABILITY
    untouched = services.task_manager.get_task(formal.task_id)
    assert untouched.metadata == FORMAL_METADATA


def test_second_apply_is_noop_and_verify_is_clean() -> None:
    services = _services()
    _create_task(services, LEGACY_METADATA)
    first = apply_migration(
        services.orchestrator, services.task_manager,
    )
    assert first.applied == 1

    second_plan = plan_migration(services.task_manager.list_tasks())
    second = apply_migration(services.orchestrator, services.task_manager, second_plan)

    assert second_plan.eligible == 0
    assert second.applied == 0
    verification = verify_migration(services.task_manager)
    assert verification.skipped_conflict == 0
    assert verification.issues == ()


def test_rollback_removes_only_markers_added_by_the_migration() -> None:
    services = _services()
    legacy = _create_task(services, LEGACY_METADATA)
    apply_migration(services.orchestrator, services.task_manager)

    result = rollback_migration(services.orchestrator, services.task_manager)

    assert result.applied == 1
    migrated = services.task_manager.get_task(legacy.task_id)
    assert METADATA_LIFECYCLE not in migrated.metadata
    assert METADATA_LEGACY_BYPASS not in migrated.metadata
    assert METADATA_ORIGIN not in migrated.metadata
    assert METADATA_LEGACY_ORIGIN_ADDED not in migrated.metadata
    assert migrated.metadata["source"] == TASK_ORIGIN_LLM_VULNERABILITY


def test_apply_skips_non_terminal_tasks() -> None:
    services = _services()
    _create_task(services, LEGACY_METADATA, status=TaskStatus.PLANNING)

    plan = plan_migration(services.task_manager.list_tasks())
    assert plan.eligible == 1

    result = apply_migration(services.orchestrator, services.task_manager, plan)

    assert result.applied == 0
    assert result.skipped_non_terminal == 1


def test_not_eligible_probe_count_matches_eligible_legacy_tasks() -> None:
    services = _services()
    _create_task(services, LEGACY_METADATA)
    _create_task(services, LEGACY_METADATA)

    plan = plan_migration(services.task_manager.list_tasks())

    assert plan.eligible == 2
    assert plan.not_eligible_llm_probe == plan.eligible


def test_write_migration_report_records_both_counts_atomically(tmp_path: Path) -> None:
    services = _services()
    _create_task(services, LEGACY_METADATA)
    _create_task(services, FORMAL_METADATA)
    dry_run = plan_migration(services.task_manager.list_tasks())
    applied = apply_migration(services.orchestrator, services.task_manager, dry_run)

    path = write_migration_report(
        dry_run=dry_run,
        apply=applied,
        artifact_root=tmp_path,
    )

    assert path.is_relative_to(tmp_path)
    report = json.loads(path.read_text(encoding="utf-8"))
    assert report["dry_run"]["scanned"] == 2
    assert report["dry_run"]["eligible"] == 1
    assert report["apply"]["applied"] == 1
    assert list(tmp_path.rglob("*.tmp")) == []


def test_cli_dry_run_and_repeated_apply_are_read_only(
    tmp_path: Path, monkeypatch, capsys,
) -> None:
    monkeypatch.setattr(bootstrap, "REPOSITORY_ROOT", tmp_path)
    services = _services()
    legacy = _create_task(services, LEGACY_METADATA)
    _create_task(services, FORMAL_METADATA)

    rc = run_pipeline(["--migrate-legacy-scan-tasks"], services=services)
    output = capsys.readouterr().out
    assert rc == 0
    assert "dry-run migration: scanned=2 eligible=1" in output
    assert "applied=0" in output
    assert "Wrote " in output
    assert "llm-vulnerability" in output

    rc = run_pipeline(["--migrate-apply"], services=services)
    output = capsys.readouterr().out
    assert rc == 0
    assert "apply migration: applied=1" in output
    migrated = services.task_manager.get_task(legacy.task_id)
    assert migrated.metadata[METADATA_LIFECYCLE] == TASK_LIFECYCLE_LEGACY_BYPASS

    before = _metadata_snapshot(services)
    rc = run_pipeline(["--migrate-legacy-scan-tasks"], services=services)
    output = capsys.readouterr().out
    assert rc == 0
    assert "eligible=0" in output
    assert _metadata_snapshot(services) == before

    rc = run_pipeline(["--migrate-verify"], services=services)
    output = capsys.readouterr().out
    assert rc == 0
    assert "issues=0" in output


def test_cli_migration_rejects_research_options() -> None:
    with pytest.raises(SystemExit) as error:
        run_pipeline(["--migrate-apply", "--target", "x"])

    assert error.value.code == 2
