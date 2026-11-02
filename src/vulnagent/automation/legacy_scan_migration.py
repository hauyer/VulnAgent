"""One-way, reversible migration of legacy scanner Task metadata.

Before AUD-02, the LLM scanner wrote Tasks itself and marked them only with
``metadata["source"] = "llm_vulnerability_scanner"``.  Those Tasks are kept
visible (silent hiding would rewrite history), labelled as a legacy bypass, and
must never be counted as course cases: a local model repeating a canary prompt
is a model-behaviour probe, not an independently verified vulnerability.

The script only touches terminal Tasks through
``Orchestrator.attach_metadata`` / ``Orchestrator.detach_metadata``; it never
writes a lifecycle status and never rewrites a historical report.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from vulnagent.cases.case_ledger import (
    COURSE_NOT_LLM_PROBE,
    SOURCE_LLM_MODEL_PROBE,
    CaseEntry,
    evaluate_course_eligibility,
)
from vulnagent.contracts import (
    METADATA_LEGACY_BYPASS,
    METADATA_LEGACY_ORIGIN_ADDED,
    METADATA_LIFECYCLE,
    METADATA_ORIGIN,
    TASK_LIFECYCLE_LEGACY_BYPASS,
    TASK_ORIGIN_LLM_VULNERABILITY,
    Task,
)

LEGACY_SOURCE_KEY = "source"
MIGRATION_ROOT = "llm-vulnerability"
REPORT_PREFIX = "migration-"


def _repository_artifact_root() -> Path:
    # Imported lazily: bootstrap imports the application graph, and this
    # module is also consumed by CLI code that already holds the services.
    from vulnagent.bootstrap import REPOSITORY_ROOT

    return Path(REPOSITORY_ROOT) / "artifacts"


def _write_json_atomically(path: Path, payload: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp")
    temporary.write_text(
        json.dumps(payload, sort_keys=True, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    os.replace(temporary, path)
    return path


@dataclass(frozen=True)
class MigrationResult:
    """Counts and identities for one dry-run / apply / verify / rollback pass."""

    scanned: int = 0
    eligible: int = 0
    applied: int = 0
    skipped_conflict: int = 0
    skipped_non_terminal: int = 0
    not_eligible_llm_probe: int = 0
    task_ids: tuple[str, ...] = ()
    conflicts: tuple[dict[str, str], ...] = ()
    issues: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "scanned": self.scanned,
            "eligible": self.eligible,
            "applied": self.applied,
            "skipped_conflict": self.skipped_conflict,
            "skipped_non_terminal": self.skipped_non_terminal,
            "not_eligible_llm_probe": self.not_eligible_llm_probe,
            "task_ids": list(self.task_ids),
            "conflicts": list(self.conflicts),
            "issues": list(self.issues),
        }


def _is_legacy_scanner_task(task: Task) -> bool:
    metadata = task.metadata or {}
    return (
        metadata.get(LEGACY_SOURCE_KEY) == TASK_ORIGIN_LLM_VULNERABILITY
        and METADATA_LIFECYCLE not in metadata
    )


def _audit_entry(task: Task) -> CaseEntry:
    """Map one legacy Task onto the ledger's refusal rule."""

    return CaseEntry(
        case_id=f"legacy-llm-probe:{task.task_id}",
        project=task.target.path,
        commit="n/a",
        root_cause_key=f"llm_probe:{task.task_id}",
        cwe="n/a",
        severity="informational",
        source=SOURCE_LLM_MODEL_PROBE,
        notes="AUD-02 legacy bypass Task; kept visible for history.",
    )


def plan_migration(tasks: Iterable[Task]) -> MigrationResult:
    """Read-only scan: never writes a Task, outputs the dry-run counts."""

    scanned = 0
    eligible_ids: list[str] = []
    conflicts: list[dict[str, str]] = []
    not_eligible = 0
    for task in tasks:
        scanned += 1
        if not _is_legacy_scanner_task(task):
            continue
        metadata = task.metadata or {}
        existing_origin = metadata.get(METADATA_ORIGIN)
        if existing_origin not in (None, "", TASK_ORIGIN_LLM_VULNERABILITY):
            conflicts.append(
                {
                    "task_id": task.task_id,
                    "origin": str(existing_origin),
                }
            )
            continue
        decision = evaluate_course_eligibility(_audit_entry(task))
        if decision.status == COURSE_NOT_LLM_PROBE:
            not_eligible += 1
        eligible_ids.append(task.task_id)
    return MigrationResult(
        scanned=scanned,
        eligible=len(eligible_ids),
        skipped_conflict=len(conflicts),
        not_eligible_llm_probe=not_eligible,
        task_ids=tuple(eligible_ids),
        conflicts=tuple(conflicts),
    )


def apply_migration(
    orchestrator: Any,
    task_manager: Any,
    plan: MigrationResult | None = None,
) -> MigrationResult:
    """Write the legacy markers through the Orchestrator on terminal Tasks."""

    planned = plan or plan_migration(task_manager.list_tasks())
    applied = 0
    skipped_non_terminal = 0
    applied_ids: list[str] = []
    for task_id in planned.task_ids:
        task = task_manager.get_task(task_id)
        if task is None:
            continue
        if not orchestrator.state_manager.is_terminal(task.status):
            # Never write a lifecycle status and never attach metadata to a
            # running Task; report the skip instead of drifting its identity.
            skipped_non_terminal += 1
            continue
        metadata = dict(task.metadata or {})
        updates: dict[str, Any] = {
            METADATA_LIFECYCLE: TASK_LIFECYCLE_LEGACY_BYPASS,
            METADATA_LEGACY_BYPASS: True,
        }
        if metadata.get(METADATA_ORIGIN) != TASK_ORIGIN_LLM_VULNERABILITY:
            updates[METADATA_ORIGIN] = TASK_ORIGIN_LLM_VULNERABILITY
            updates[METADATA_LEGACY_ORIGIN_ADDED] = True
        orchestrator.attach_metadata(task_id, updates)
        applied += 1
        applied_ids.append(task_id)
    return MigrationResult(
        scanned=planned.scanned,
        eligible=planned.eligible,
        applied=applied,
        skipped_conflict=planned.skipped_conflict,
        skipped_non_terminal=skipped_non_terminal,
        not_eligible_llm_probe=planned.not_eligible_llm_probe,
        task_ids=tuple(applied_ids),
        conflicts=planned.conflicts,
    )


def verify_migration(task_manager: Any) -> MigrationResult:
    """Read-only check that no unlabelled legacy Task remains."""

    remaining = [
        task.task_id
        for task in task_manager.list_tasks()
        if _is_legacy_scanner_task(task)
    ]
    issues: list[str] = []
    for task in task_manager.list_tasks():
        metadata = task.metadata or {}
        if metadata.get(METADATA_LEGACY_BYPASS) is True:
            if metadata.get(METADATA_LIFECYCLE) != TASK_LIFECYCLE_LEGACY_BYPASS:
                issues.append(
                    f"{task.task_id}: legacy marker without legacy lifecycle"
                )
        elif metadata.get(METADATA_LIFECYCLE) == TASK_LIFECYCLE_LEGACY_BYPASS:
            issues.append(f"{task.task_id}: legacy lifecycle without marker")
    return MigrationResult(
        skipped_conflict=len(remaining),
        issues=tuple(issues),
    )


def rollback_migration(
    orchestrator: Any,
    task_manager: Any,
) -> MigrationResult:
    """Remove only markers this migration added; historical facts stay intact."""

    rolled_back = 0
    rolled_ids: list[str] = []
    for task in task_manager.list_tasks():
        metadata = task.metadata or {}
        if metadata.get(METADATA_LEGACY_BYPASS) is not True:
            continue
        if not orchestrator.state_manager.is_terminal(task.status):
            continue
        keys = [METADATA_LIFECYCLE, METADATA_LEGACY_BYPASS]
        if metadata.get(METADATA_LEGACY_ORIGIN_ADDED) is True:
            keys.extend((METADATA_ORIGIN, METADATA_LEGACY_ORIGIN_ADDED))
        orchestrator.detach_metadata(task.task_id, keys)
        rolled_back += 1
        rolled_ids.append(task.task_id)
    return MigrationResult(applied=rolled_back, task_ids=tuple(rolled_ids))


def migration_report_path(
    *,
    artifact_root: Path | None = None,
    timestamp: datetime | None = None,
) -> Path:
    """Return the machine-readable migration report path for this run."""

    root = artifact_root or _repository_artifact_root()
    moment = timestamp or datetime.now(timezone.utc)
    stamp = moment.strftime("%Y%m%dT%H%M%SZ")
    return root / MIGRATION_ROOT / f"{REPORT_PREFIX}{stamp}.json"


def write_migration_report(
    *,
    dry_run: MigrationResult,
    apply: MigrationResult | None = None,
    verify: MigrationResult | None = None,
    rollback: MigrationResult | None = None,
    artifact_root: Path | None = None,
) -> Path:
    """Persist both the dry-run and apply counts for report consumption."""

    payload: dict[str, Any] = {
        "schema_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "dry_run": dry_run.to_dict(),
        "apply": apply.to_dict() if apply is not None else None,
        "verify": verify.to_dict() if verify is not None else None,
        "rollback": rollback.to_dict() if rollback is not None else None,
    }
    return _write_json_atomically(
        migration_report_path(artifact_root=artifact_root), payload,
    )


__all__ = [
    "LEGACY_SOURCE_KEY",
    "MIGRATION_ROOT",
    "MigrationResult",
    "apply_migration",
    "migration_report_path",
    "plan_migration",
    "rollback_migration",
    "verify_migration",
    "write_migration_report",
]
