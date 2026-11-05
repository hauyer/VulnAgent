"""Stage E, layer 2: application-service import entry.

Takes the read-only :class:`~vulnagent.cases.course_import_adapter.ParsedBatch`
and writes its products into the **shared repositories** (task / evidence /
context stores -- the same ports ``ApplicationServices`` holds) plus the
single canonical course case ledger JSON.

Split rationale (guide ``course_development_guide_2026-10-19.md`` §3.E):

* The adapter never writes anything; this service is the ONLY writer of
  imported course facts, so there is exactly one ledger and one repository
  path -- no parallel case source.
* Each import action gets a fresh ``import_id`` recorded on the Task
  metadata and the saved AnalysisContext; the original run identity
  (``source_runner`` / ``original_run_id``) is preserved alongside it.
* Import is **idempotent**: a material whose case_id already exists in the
  canonical ledger with identical sealed facts (input hash, root-cause key,
  discovery run, review status) is recorded as ``already_present`` and
  causes NO new Task / Evidence / Context / ledger row.  A case_id that
  exists with DIFFERENT sealed facts is refused (``pending``) rather than
  silently overwritten.
* Honesty is enforced at write time: ``review_status=pending`` from the
  adapter is never promoted to ``confirmed`` here, and the old judge run ids
  are never renamed into a VerificationAgent identity (the adapter already
  seals ``verification_run_provenance`` on the Task metadata).
"""

from __future__ import annotations

import json
import logging
import os
import threading
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from vulnagent.cases.case_ledger import CaseEntry, CaseLedger
from vulnagent.cases.course_import_adapter import (
    PARSE_BLOCKED,
    PARSE_IMPORTED,
    PARSE_PENDING,
    ParsedBatch,
    ParsedMaterial,
)
from vulnagent.contracts import (
    ANALYSIS_MODE_COURSE_IMPORT,
    ANALYSIS_MODE_KEY,
    AnalysisContext,
    Evidence,
    ReportResult,
    Target,
    Task,
    VulnerabilityCandidate,
    VulnerabilityLocation,
    VulnerabilityStatus,
)
from vulnagent.contracts.common import utc_now

log = logging.getLogger(__name__)

CATEGORY_IMPORTED = "imported"
CATEGORY_ALREADY_PRESENT = "already_present"
CATEGORY_PENDING = "pending"
CATEGORY_BLOCKED = "blocked"


class _TaskStore(Protocol):
    """Write/read port used by the import service.

    Both :class:`~vulnagent.core.task_manager.InMemoryTaskManager` and
    :class:`~vulnagent.storage.sqlite.SQLiteRepository` satisfy this shape
    structurally (``create_task`` mints the real task id).
    """

    def get_task(self, task_id: str) -> Task | None: ...
    def list_tasks(self) -> list[Task]: ...
    def create_task(
        self, target: Target, metadata: dict[str, Any] | None = None
    ) -> Task: ...


class _EvidenceStore(Protocol):
    def save(self, evidence: Evidence) -> Evidence: ...


class _ContextStore(Protocol):
    def save_context(self, context: AnalysisContext) -> AnalysisContext: ...


@dataclass(frozen=True)
class ImportOutcome:
    """Per-material result of one import action."""

    case_id: str
    category: str
    reason: str = ""
    task_id: str | None = None
    evidence_ids: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "category": self.category,
            "reason": self.reason,
            "task_id": self.task_id,
            "evidence_ids": list(self.evidence_ids),
        }


@dataclass(frozen=True)
class ImportReport:
    """Structured import report (counts + per-case reasons)."""

    import_id: str
    imported_at: str
    outcomes: tuple[ImportOutcome, ...]

    def count(self, category: str) -> int:
        return sum(1 for o in self.outcomes if o.category == category)

    @property
    def n_imported(self) -> int:
        return self.count(CATEGORY_IMPORTED)

    @property
    def n_already_present(self) -> int:
        return self.count(CATEGORY_ALREADY_PRESENT)

    @property
    def n_pending(self) -> int:
        return self.count(CATEGORY_PENDING)

    @property
    def n_blocked(self) -> int:
        return self.count(CATEGORY_BLOCKED)

    def to_dict(self) -> dict[str, Any]:
        return {
            "import_id": self.import_id,
            "imported_at": self.imported_at,
            "counts": {
                CATEGORY_IMPORTED: self.n_imported,
                CATEGORY_ALREADY_PRESENT: self.n_already_present,
                CATEGORY_PENDING: self.n_pending,
                CATEGORY_BLOCKED: self.n_blocked,
            },
            "outcomes": [o.to_dict() for o in self.outcomes],
        }


_PROCESS_LOCK = threading.RLock()


@contextmanager
def ledger_lock(
    ledger_path: str | Path,
    *,
    thread_lock: threading.RLock | None = None,
) -> Iterator[None]:
    """Serialize ledger mutations across threads and processes."""
    path = Path(ledger_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = path.with_suffix(path.suffix + ".lock")
    with (thread_lock or _PROCESS_LOCK), lock_path.open("a+b") as stream:
        if stream.seek(0, os.SEEK_END) == 0:
            stream.write(b"\0")
            stream.flush()
        stream.seek(0)
        if os.name == "nt":
            import msvcrt

            msvcrt.locking(stream.fileno(), msvcrt.LK_LOCK, 1)

            def unlock() -> None:
                msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(stream.fileno(), fcntl.LOCK_EX)

            def unlock() -> None:
                fcntl.flock(stream.fileno(), fcntl.LOCK_UN)
        try:
            yield
        finally:
            stream.seek(0)
            unlock()


class CourseImportService:
    """Write adapter products into the shared repository + canonical ledger."""

    def __init__(
        self,
        *,
        task_store: _TaskStore,
        evidence_store: _EvidenceStore,
        context_store: _ContextStore,
        ledger_path: str | Path,
    ) -> None:
        self._tasks = task_store
        self._evidence = evidence_store
        self._contexts = context_store
        self._ledger_path = Path(ledger_path)
        self._thread_lock = threading.RLock()

    @contextmanager
    def _ledger_lock(self) -> Iterator[None]:
        """Serialize imports across threads and processes for this ledger."""
        with ledger_lock(self._ledger_path, thread_lock=self._thread_lock):
            yield

    # ------------------------------------------------------------------ #
    # internal helpers
    # ------------------------------------------------------------------ #
    def _load_ledger(self) -> CaseLedger:
        if not self._ledger_path.is_file():
            return CaseLedger()
        try:
            return CaseLedger.load_json(self._ledger_path)
        except (json.JSONDecodeError, OSError, ValueError) as exc:
            # A corrupt canonical ledger must NOT be silently reset to empty:
            # that would make every known case "new" on the next run and
            # duplicate them. Hard-stop with a clear reason instead.
            raise RuntimeError(
                f"canonical course ledger unreadable at "
                f"{self._ledger_path}: {exc!r}"
            ) from exc

    @staticmethod
    def _same_sealed_facts(existing: CaseEntry, mat: ParsedMaterial) -> bool:
        e = mat.entry
        return (
            e is not None
            and existing.input_sha256 == e.input_sha256
            and existing.root_cause_key == e.root_cause_key
            and existing.discovery_run_id == e.discovery_run_id
            and existing.verification_run_id == e.verification_run_id
            and existing.review_status == e.review_status
        )

    def _existing_task_by_case(self) -> dict[str, Task]:
        out: dict[str, Task] = {}
        for t in self._tasks.list_tasks():
            if (t.metadata or {}).get(ANALYSIS_MODE_KEY) == ANALYSIS_MODE_COURSE_IMPORT:
                case_id = (t.metadata or {}).get("imported_case_id")
                if case_id:
                    out[case_id] = t
        return out

    # ------------------------------------------------------------------ #
    # main entry
    # ------------------------------------------------------------------ #
    def import_materials(self, batch: ParsedBatch) -> ImportReport:
        with self._ledger_lock():
            return self._import_materials_locked(batch)

    def _import_materials_locked(self, batch: ParsedBatch) -> ImportReport:
        # G5: use a UUID run identity instead of a second-level timestamp so
        # concurrent retries / restarts never collide.  The human-readable
        # timestamp stays on the ImportReport for the log projection.
        import_id = "course-import-" + uuid.uuid4().hex
        ledger = self._load_ledger()
        existing_task_by_case = self._existing_task_by_case()
        outcomes: list[ImportOutcome] = []

        for mat in batch.materials:
            if mat.status != PARSE_IMPORTED:
                category = (
                    CATEGORY_BLOCKED
                    if mat.status == PARSE_BLOCKED
                    else CATEGORY_PENDING
                )
                reason = "; ".join(mat.reasons) or mat.status
                log.warning("course import %s: case=%s reason=%s",
                            category, mat.case_id, reason)
                outcomes.append(ImportOutcome(mat.case_id, category, reason))
                continue

            entry = mat.entry
            task = mat.task
            assert entry is not None and task is not None

            prior = ledger.get(mat.case_id)
            if prior is not None:
                if self._same_sealed_facts(prior, mat):
                    # G5: ledger says already_present, but the Repository must
                    # still contain the Task (process restart / repo swap).
                    # If the Repository lost the row, we re-import rather than
                    # silently claiming "already present".
                    stored = existing_task_by_case.get(mat.case_id)
                    if stored is not None:
                        log.info(
                            "course import already_present: %s (unchanged sealed "
                            "facts, Repository row confirmed)",
                            mat.case_id,
                        )
                        outcomes.append(ImportOutcome(
                            mat.case_id, CATEGORY_ALREADY_PRESENT,
                            reason="already sealed in canonical ledger; unchanged "
                                   "and Repository row confirmed",
                            task_id=stored.task_id,
                        ))
                        continue
                    # Ledger row exists but the Repository lost the Task.
                    # Re-create the repository projection using the same sealed
                    # facts, then retain the existing ledger entry.
                    log.warning(
                        "course import: ledger says already_present for %s "
                        "but Repository has no Task; re-importing",
                        mat.case_id,
                    )
                else:
                    log.error(
                        "course import refused: case_id=%s exists in ledger "
                        "with DIFFERENT sealed facts; manual review required "
                        "before re-import",
                        mat.case_id,
                    )
                    outcomes.append(ImportOutcome(
                        mat.case_id, CATEGORY_PENDING,
                        reason=(
                            "case_id already present in canonical ledger with "
                            "different sealed facts; refusing to overwrite"
                        ),
                    ))
                    continue

            # -- write into the shared repositories -------------------- #
            stored_task = existing_task_by_case.get(mat.case_id)
            if stored_task is None:
                stored_task = self._tasks.create_task(
                    task.target,
                    metadata={**task.metadata, "import_id": import_id},
                )
                existing_task_by_case[mat.case_id] = stored_task
            saved_evidence = []
            for ev in mat.evidence:
                bound = ev.model_copy(update={"task_id": stored_task.task_id})
                saved_evidence.append(self._evidence.save(bound))

            # Create an actual pending public Candidate so the shared Context
            # can later enter the ordinary VerificationAgent path. Imported
            # severity and judge labels remain source material, never a
            # verification verdict.
            candidate = VulnerabilityCandidate(
                vulnerability_id=f"imported-{mat.case_id}",
                task_id=stored_task.task_id,
                title=f"Imported unverified candidate: {mat.case_id}",
                vulnerability_type="imported_course_material",
                cwe_id=entry.cwe if entry.cwe and entry.cwe.lower() != "n/a" else None,
                description=(
                    f"Imported material for {entry.project}; root-cause key: "
                    f"{entry.root_cause_key}. Source status remains "
                    f"{entry.review_status}; formal independent verification "
                    "has not run."
                ),
                target_id=stored_task.target.target_id,
                location=VulnerabilityLocation(),
                source_agent="course_import_adapter",
                source_type="course_import",
                producer="course_import_service",
                confidence=0.25,
                severity=entry.severity,
                evidence_ids=[e.evidence_id for e in saved_evidence],
                status=VulnerabilityStatus.CANDIDATE,
                metadata={
                    "course_import": {
                        "case_id": mat.case_id,
                        "import_id": import_id,
                        "source_runner": mat.source_runner,
                        "original_run_id": mat.original_run_id,
                        "import_review_status": entry.review_status,
                        "verification_status": "not_run",
                        "severity_is_unverified_source_suggestion": True,
                        "missing_items": [
                            "independent verification not yet run",
                            "severity not evidence-assessed",
                            "fix validation not performed",
                        ],
                    },
                },
            )

            # G5: build a "material pending review" report so the formal API
            # report endpoint no longer returns 404 on imported tasks.  This
            # is NOT a VerificationResult -- it lists what was imported and
            # what is still missing; subsequent review still goes through the
            # original VerificationAgent.
            pending_report = ReportResult(
                task_id=stored_task.task_id,
                content={
                    "report_type": "course_import_pending_review",
                    "case_id": mat.case_id,
                    "candidate_id": candidate.vulnerability_id,
                    "candidate_status": candidate.status.value,
                    "review_status": entry.review_status,
                    "source_runner": mat.source_runner,
                    "original_run_id": mat.original_run_id,
                    "root_cause_key": entry.root_cause_key,
                    "missing_items": [
                        "independent verification not yet run",
                        "severity not evidence-assessed",
                        "fix validation not performed",
                    ],
                    "note": (
                        "This is an imported course material pending review. "
                        "No VerificationResult has been produced yet; the "
                        "candidate remains CANDIDATE pending formal verification."
                    ),
                },
                metadata={
                    "import_id": import_id,
                    "generator": "course_import_service",
                },
            )
            self._contexts.save_context(AnalysisContext(
                task=stored_task,
                findings=[candidate],
                evidence=saved_evidence,
                reports=[pending_report],
                metadata={
                    "import_id": import_id,
                    "imported_case_id": mat.case_id,
                    "source_runner": mat.source_runner,
                    "original_run_id": mat.original_run_id,
                    "root_cause_key": entry.root_cause_key,
                    "course_review_status": entry.review_status,
                    "course_local_only": True,
                },
            ))

            if prior is None:
                ledger.add(entry)
            log.info(
                "course import imported: %s -> task=%s evidence=%d",
                mat.case_id, stored_task.task_id, len(saved_evidence),
            )
            outcomes.append(ImportOutcome(
                mat.case_id, CATEGORY_IMPORTED,
                reason="sealed into shared repository + canonical ledger",
                task_id=stored_task.task_id,
                evidence_ids=tuple(e.evidence_id for e in saved_evidence),
            ))

        # Dedup guard: same root_cause_key across entries is a counting
        # matter for the ledger (already deduped there), but it must be
        # visible in the import log instead of silently tolerated.
        by_root: dict[str, list[str]] = {}
        for e in ledger:
            by_root.setdefault(e.root_cause_key, []).append(e.case_id)
        for key, ids in by_root.items():
            if len(ids) > 1:
                log.warning(
                    "course import: root_cause_key %s shared by %s -- counted "
                    "once per ledger dedup rules", key, sorted(ids),
                )

        ledger.validate()
        self._ledger_path.parent.mkdir(parents=True, exist_ok=True)
        ledger.dump_json(self._ledger_path)

        report = ImportReport(
            import_id=import_id,
            imported_at=utc_now().isoformat(),
            outcomes=tuple(outcomes),
        )
        log.info(
            "course import %s finished: imported=%d already_present=%d "
            "pending=%d blocked=%d ledger=%s",
            import_id, report.n_imported, report.n_already_present,
            report.n_pending, report.n_blocked, self._ledger_path,
        )
        return report


__all__ = [
    "CATEGORY_IMPORTED",
    "CATEGORY_ALREADY_PRESENT",
    "CATEGORY_PENDING",
    "CATEGORY_BLOCKED",
    "ImportOutcome",
    "ImportReport",
    "CourseImportService",
]
