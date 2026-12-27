"""Small SQLite repository adapter for tasks, evidence and final contexts."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from pathlib import Path
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from datetime import timedelta
from typing import Any, Callable

from vulnagent.contracts import (
    AnalysisContext,
    Evidence,
    Target,
    Task,
    TaskLease,
    TaskLeaseLostError,
    TaskStatus,
)
from vulnagent.contracts.common import utc_now
from vulnagent.utils.ids import new_task_id
from vulnagent.utils.terminal_snapshot import bind_terminal_reports


class SQLiteRepository:
    """Implement repository ports using JSON snapshots in a local SQLite file.

    The adapter is intentionally narrow: Core depends on repository methods,
    while SQLite details remain behind this boundary. A connection is opened
    per operation so separate application instances can observe committed data.
    """

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path).expanduser().resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        # Injectable clock: tests drive lease expiry without sleeping, and no
        # other module's perception of time is disturbed.
        self._clock: Callable[[], float] = time.time
        self._initialize()

    def _now(self) -> float:
        return float(self._clock())

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.path, timeout=10)
        try:
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("PRAGMA busy_timeout = 10000")
            with connection:
                yield connection
        finally:
            connection.close()

    def _initialize(self) -> None:
        with self._lock, self._connect() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS tasks (
                    task_id TEXT PRIMARY KEY,
                    payload TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS evidence (
                    evidence_id TEXT PRIMARY KEY,
                    task_id TEXT NOT NULL,
                    fingerprint TEXT NOT NULL UNIQUE,
                    payload TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_evidence_task
                    ON evidence(task_id);
                CREATE TABLE IF NOT EXISTS contexts (
                    task_id TEXT PRIMARY KEY,
                    payload TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS task_leases (
                    task_id TEXT PRIMARY KEY,
                    owner_id TEXT NOT NULL,
                    lease_until REAL NOT NULL,
                    generation INTEGER NOT NULL DEFAULT 0
                );
                """
            )
            self._migrate_lease_generation(connection)

    def _migrate_lease_generation(self, connection: sqlite3.Connection) -> None:
        """Add the fencing token to a database created by an older build.

        ``CREATE TABLE IF NOT EXISTS`` never alters an existing table, so the
        column is added explicitly inside one write transaction; two processes
        migrating at once therefore cannot add it twice.
        """
        connection.execute("BEGIN IMMEDIATE")
        columns = {
            row[1]
            for row in connection.execute("PRAGMA table_info(task_leases)")
        }
        if "generation" not in columns:
            connection.execute(
                """
                ALTER TABLE task_leases
                ADD COLUMN generation INTEGER NOT NULL DEFAULT 0
                """
            )

    # ------------------------------------------------------------------ #
    # task write leases (fencing tokens)
    # ------------------------------------------------------------------ #
    def acquire_task_lease(
        self,
        task_id: str,
        owner_id: str,
        *,
        lease_seconds: float = 300.0,
    ) -> TaskLease | None:
        """Atomically acquire a task write lease, or take over an expired one.

        Returns the lease credential (truthy) on success and ``None`` when a
        live lease is still held by another execution.  The return value stays
        truthy-testable for callers written against the earlier boolean API.
        """
        if not owner_id or lease_seconds <= 0:
            raise ValueError("owner_id and positive lease_seconds are required")
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            # Read the clock only after the write lock is held, so a lock wait
            # cannot hand back an already-expired lease.
            now = self._now()
            row = connection.execute(
                """
                INSERT INTO task_leases(
                    task_id, owner_id, lease_until, generation
                )
                VALUES (?, ?, ?, 1)
                ON CONFLICT(task_id) DO UPDATE SET
                    owner_id = excluded.owner_id,
                    lease_until = excluded.lease_until,
                    generation = task_leases.generation + 1
                WHERE task_leases.lease_until <= ?
                RETURNING generation
                """,
                (task_id, owner_id, now + lease_seconds, now),
            ).fetchone()
            if row is None:
                return None
            return TaskLease(
                task_id=task_id, owner_id=owner_id, generation=int(row[0]),
                expires_at=now + lease_seconds,
            )

    def acquire_write_lease(
        self,
        task_id: str,
        owner_id: str,
        *,
        lease_seconds: float = 300.0,
    ) -> TaskLease | None:
        """Explicit alias for :meth:`acquire_task_lease`."""
        return self.acquire_task_lease(
            task_id, owner_id, lease_seconds=lease_seconds)

    def refresh_task_lease(
        self,
        task_id: str,
        owner_id: str,
        *,
        lease_seconds: float = 300.0,
        generation: int | None = None,
    ) -> bool:
        """Extend a still-owned lease; an expired lease cannot be revived.

        When ``generation`` is supplied (formal execution path) the renewal must
        match the credential's generation exactly, so a superseded execution
        cannot renew itself back into ownership.
        """
        if lease_seconds <= 0:
            raise ValueError("lease_seconds must be positive")
        now = self._now()
        sql = """
            UPDATE task_leases SET lease_until = ?
            WHERE task_id = ? AND owner_id = ? AND lease_until > ?
        """
        params: tuple[Any, ...] = (now + lease_seconds, task_id, owner_id, now)
        if generation is not None:
            sql += " AND generation = ?"
            params = (*params, generation)
        with self._lock, self._connect() as connection:
            cursor = connection.execute(sql, params)
            return cursor.rowcount == 1

    def release_task_lease(
        self,
        task_id: str,
        owner_id: str,
        *,
        generation: int | None = None,
    ) -> bool:
        """Release only the lease still owned by this execution.

        The row is retained with an empty owner so the generation keeps
        increasing; deleting it would restart at 1 and let an old credential
        collide with a new one.
        """
        sql = """
            UPDATE task_leases
            SET owner_id = '', lease_until = 0
            WHERE task_id = ? AND owner_id = ?
        """
        params: tuple[Any, ...] = (task_id, owner_id)
        if generation is not None:
            sql += " AND generation = ?"
            params = (*params, generation)
        with self._lock, self._connect() as connection:
            cursor = connection.execute(sql, params)
            return cursor.rowcount == 1

    def refresh_write_lease(
        self,
        lease: TaskLease,
        *,
        lease_seconds: float = 300.0,
    ) -> bool:
        """Renew exactly this credential (task + owner + generation)."""
        return self.refresh_task_lease(
            lease.task_id, lease.owner_id,
            lease_seconds=lease_seconds, generation=lease.generation,
        )

    def release_write_lease(self, lease: TaskLease) -> bool:
        """Release exactly this credential (task + owner + generation)."""
        return self.release_task_lease(
            lease.task_id, lease.owner_id, generation=lease.generation)

    @staticmethod
    def _require_write_lease(
        connection: sqlite3.Connection,
        task_id: str,
        lease: TaskLease,
        now: float,
    ) -> None:
        """Require the SAME transaction to still hold the given lease.

        The connection is passed in on purpose: re-opening one here would check
        ownership in a different transaction from the write it guards.
        """
        if lease.task_id != task_id:
            raise TaskLeaseLostError("task lease belongs to another task")
        row = connection.execute(
            """
            SELECT 1 FROM task_leases
            WHERE task_id = ? AND owner_id = ? AND generation = ?
              AND lease_until > ?
            """,
            (task_id, lease.owner_id, lease.generation, now),
        ).fetchone()
        if row is None:
            raise TaskLeaseLostError(
                "task write lease expired or was replaced")

    def _guard_task_write(
        self,
        connection: sqlite3.Connection,
        task_id: str,
        lease: TaskLease | None,
    ) -> None:
        """Authorise one write inside the caller's open transaction."""
        if lease is not None:
            self._require_write_lease(connection, task_id, lease, self._now())
            return
        # Legacy / initialisation calls carry no credential.  They are only
        # allowed while no other execution holds a live lease.
        row = connection.execute(
            "SELECT owner_id, lease_until FROM task_leases WHERE task_id = ?",
            (task_id,),
        ).fetchone()
        if row is not None and row[0] and row[1] > self._now():
            raise TaskLeaseLostError(
                "task is owned by another execution; an unleased write is "
                "refused"
            )


    @staticmethod
    def _payload(value: Any) -> str:
        return value.model_dump_json()

    def create_task(
        self,
        target: Target,
        metadata: dict[str, Any] | None = None,
    ) -> Task:
        """Create and atomically persist a new task."""
        task = Task(task_id=new_task_id(), target=target, metadata=metadata or {})
        with self._lock, self._connect() as connection:
            connection.execute(
                "INSERT INTO tasks(task_id, payload, updated_at) VALUES (?, ?, ?)",
                (task.task_id, self._payload(task), task.updated_at.isoformat()),
            )
        return task.model_copy(deep=True)

    def get_task(self, task_id: str) -> Task | None:
        """Load one isolated task snapshot."""
        with self._lock, self._connect() as connection:
            row = connection.execute(
                "SELECT payload FROM tasks WHERE task_id = ?",
                (task_id,),
            ).fetchone()
        return None if row is None else Task.model_validate_json(row[0])

    def list_tasks(self) -> list[Task]:
        """List tasks from newest update to oldest."""
        with self._lock, self._connect() as connection:
            rows = connection.execute(
                "SELECT payload FROM tasks ORDER BY updated_at DESC, task_id"
            ).fetchall()
        return [Task.model_validate_json(row[0]) for row in rows]

    @staticmethod
    def _next_updated_at(previous: Any) -> Any:
        """Guarantee strictly monotonic updated_at version tokens on Windows."""
        candidate = utc_now()
        if previous is not None and candidate <= previous:
            return previous + timedelta(microseconds=1)
        return candidate

    def update_task(
        self,
        task_id: str,
        *,
        status: TaskStatus | None = None,
        error: str | None = None,
        metadata: dict[str, Any] | None = None,
        lease: TaskLease | None = None,
    ) -> Task:
        """Update a task snapshot under one SQLite transaction.

        The write is fenced by ``lease`` when supplied, and an unleased write is
        refused while another execution owns a live lease for this task.
        """
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            self._guard_task_write(connection, task_id, lease)
            row = connection.execute(
                "SELECT payload FROM tasks WHERE task_id = ?",
                (task_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Unknown task: {task_id}")
            updated = Task.model_validate_json(row[0])
            if status is not None:
                updated.status = status
            if error is not None:
                updated.error = error
            elif status is not None and status is not TaskStatus.FAILED:
                updated.error = None
            if metadata is not None:
                updated.metadata.update(metadata)
            updated.updated_at = self._next_updated_at(updated.updated_at)
            connection.execute(
                "UPDATE tasks SET payload = ?, updated_at = ? WHERE task_id = ?",
                (self._payload(updated), updated.updated_at.isoformat(), task_id),
            )
            self._guard_task_write(connection, task_id, lease)
        return updated.model_copy(deep=True)

    def replace_metadata(
        self,
        task_id: str,
        metadata: dict[str, Any],
        *,
        lease: TaskLease | None = None,
    ) -> Task:
        """Replace the complete metadata map under one transaction.

        Mirrors ``InMemoryTaskManager.replace_metadata``; ``update_task``
        only merges, so key removal needs this explicit narrow method.
        """
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            self._guard_task_write(connection, task_id, lease)
            row = connection.execute(
                "SELECT payload FROM tasks WHERE task_id = ?",
                (task_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Unknown task: {task_id}")
            updated = Task.model_validate_json(row[0])
            updated.metadata = dict(metadata)
            updated.updated_at = self._next_updated_at(updated.updated_at)
            connection.execute(
                "UPDATE tasks SET payload = ?, updated_at = ? WHERE task_id = ?",
                (self._payload(updated), updated.updated_at.isoformat(), task_id),
            )
            self._guard_task_write(connection, task_id, lease)
        return updated.model_copy(deep=True)

    def compare_and_swap_metadata(
        self,
        task_id: str,
        *,
        expected_updated_at: Any,
        metadata: dict[str, Any] | None = None,
        remove_keys: Iterable[str] = (),
    ) -> Task | None:
        """Merge/remove metadata only if the stored snapshot is unchanged.

        The read, the ``updated_at`` comparison and the write happen inside one
        ``BEGIN IMMEDIATE`` transaction, so two processes attaching metadata to
        the same terminal Task cannot silently overwrite each other: the loser
        receives ``None`` and must re-read.
        """
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            self._guard_task_write(connection, task_id, None)
            row = connection.execute(
                "SELECT payload FROM tasks WHERE task_id = ?",
                (task_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Unknown task: {task_id}")
            task = Task.model_validate_json(row[0])
            if task.updated_at != expected_updated_at:
                return None
            updated = task.model_copy(deep=True)
            if metadata is not None:
                updated.metadata.update(metadata)
            for key in remove_keys:
                updated.metadata.pop(key, None)
            updated.updated_at = self._next_updated_at(task.updated_at)
            connection.execute(
                "UPDATE tasks SET payload = ?, updated_at = ? WHERE task_id = ?",
                (self._payload(updated), updated.updated_at.isoformat(), task_id),
            )
            self._guard_task_write(connection, task_id, None)
        return updated.model_copy(deep=True)

    def add(self, evidence: Evidence) -> Evidence:
        """Backward-compatible alias for ``save``."""
        return self.save(evidence)

    def save(self, evidence: Evidence) -> Evidence:
        """Persist evidence with semantic de-duplication across restarts."""
        fingerprint = self._evidence_fingerprint(evidence)
        with self._lock, self._connect() as connection:
            by_id = connection.execute(
                "SELECT fingerprint, payload FROM evidence WHERE evidence_id = ?",
                (evidence.evidence_id,),
            ).fetchone()
            if by_id is not None:
                if by_id[0] != fingerprint:
                    raise ValueError(
                        f"Evidence ID {evidence.evidence_id} is immutable"
                    )
                return Evidence.model_validate_json(by_id[1])
            duplicate = connection.execute(
                "SELECT payload FROM evidence WHERE fingerprint = ?",
                (fingerprint,),
            ).fetchone()
            if duplicate is not None:
                return Evidence.model_validate_json(duplicate[0])
            connection.execute(
                """
                INSERT INTO evidence(
                    evidence_id, task_id, fingerprint, payload, created_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    evidence.evidence_id,
                    evidence.task_id,
                    fingerprint,
                    self._payload(evidence),
                    evidence.created_at.isoformat(),
                ),
            )
        return evidence.model_copy(deep=True)

    @staticmethod
    def _evidence_fingerprint(evidence: Evidence) -> str:
        payload = evidence.model_dump(
            mode="json",
            exclude={"evidence_id", "created_at"},
        )
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(encoded.encode("utf-8")).hexdigest()

    def get(self, evidence_id: str) -> Evidence | None:
        """Load one evidence snapshot."""
        with self._lock, self._connect() as connection:
            row = connection.execute(
                "SELECT payload FROM evidence WHERE evidence_id = ?",
                (evidence_id,),
            ).fetchone()
        return None if row is None else Evidence.model_validate_json(row[0])

    def list_by_task(self, task_id: str) -> list[Evidence]:
        """List evidence for one task in creation order."""
        with self._lock, self._connect() as connection:
            rows = connection.execute(
                """
                SELECT payload FROM evidence
                WHERE task_id = ? ORDER BY created_at, evidence_id
                """,
                (task_id,),
            ).fetchall()
        return [Evidence.model_validate_json(row[0]) for row in rows]

    def list_by_finding(self, finding_id: str) -> list[Evidence]:
        """Filter structured finding associations without SQL JSON extensions."""
        return [
            item
            for task in self.list_tasks()
            for item in self.list_by_task(task.task_id)
            if item.data.get("finding_id") == finding_id
            or finding_id in item.data.get("finding_ids", [])
        ]

    def save_context(
        self,
        context: AnalysisContext,
        *,
        lease: TaskLease | None = None,
    ) -> AnalysisContext:
        """Persist the complete API-facing analysis aggregate.

        ``lease`` is optional only for initialisation/import callers: when some
        other execution holds a live lease, an unleased write is refused instead
        of silently overwriting the owner's context.
        """
        snapshot = context.model_copy(deep=True)
        task_id = snapshot.task.task_id
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            self._guard_task_write(connection, task_id, lease)
            connection.execute(
                """
                INSERT INTO contexts(task_id, payload, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(task_id) DO UPDATE SET
                    payload = excluded.payload,
                    updated_at = excluded.updated_at
                """,
                (
                    task_id,
                    self._payload(snapshot),
                    snapshot.task.updated_at.isoformat(),
                ),
            )
            self._guard_task_write(connection, task_id, lease)
        return snapshot.model_copy(deep=True)

    def _write_context_bundle(
        self,
        connection: sqlite3.Connection,
        snapshot: AnalysisContext,
    ) -> None:
        """Write a validated Context and its Evidence using an open transaction."""
        task_id = snapshot.task.task_id
        by_id: dict[str, Evidence] = {}
        for evidence in snapshot.evidence:
            if evidence.task_id != task_id:
                raise ValueError("context Evidence belongs to another Task")
            previous = by_id.get(evidence.evidence_id)
            if previous is not None:
                if self._evidence_fingerprint(previous) != self._evidence_fingerprint(evidence):
                    raise ValueError(
                        "Context contains conflicting objects for one Evidence ID"
                    )
                continue
            by_id[evidence.evidence_id] = evidence

        for evidence in by_id.values():
            fingerprint = self._evidence_fingerprint(evidence)
            existing = connection.execute(
                "SELECT fingerprint, payload FROM evidence WHERE evidence_id = ?",
                (evidence.evidence_id,),
            ).fetchone()
            if existing is not None:
                if existing[0] != fingerprint:
                    raise ValueError(
                        f"Evidence ID {evidence.evidence_id} is immutable"
                    )
                continue
            duplicate = connection.execute(
                "SELECT evidence_id FROM evidence WHERE fingerprint = ?",
                (fingerprint,),
            ).fetchone()
            if duplicate is not None:
                raise ValueError(
                    "Context Evidence semantically duplicates a different ID; "
                    "refusing a dangling Context reference"
                )
            connection.execute(
                """
                INSERT INTO evidence(
                    evidence_id, task_id, fingerprint, payload, created_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    evidence.evidence_id,
                    evidence.task_id,
                    fingerprint,
                    self._payload(evidence),
                    evidence.created_at.isoformat(),
                ),
            )
        connection.execute(
            """
            INSERT INTO contexts(task_id, payload, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(task_id) DO UPDATE SET
                payload = excluded.payload,
                updated_at = excluded.updated_at
            """,
            (
                task_id,
                self._payload(snapshot),
                snapshot.task.updated_at.isoformat(),
            ),
        )

    def save_context_with_evidence(
        self,
        context: AnalysisContext,
        *,
        lease: TaskLease | None = None,
    ) -> AnalysisContext:
        """Atomically persist a context and every Evidence object it references.

        The regular repository ports keep Evidence and Context independently
        usable. The formal SQLite composition also implements this stronger
        progress boundary so a process restart cannot observe an Evidence row
        without its matching Context link, or a Context link without its row.
        Conflicting IDs and semantic deduplication to another ID fail the whole
        transaction instead of silently producing dangling references.

        When ``lease`` is supplied the write is fenced: the SAME transaction
        proves the caller still owns the task, before and after the bundle
        write, so a superseded execution can never overwrite a newer one.
        """
        snapshot = context.model_copy(deep=True)
        task_id = snapshot.task.task_id
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            self._guard_task_write(connection, task_id, lease)
            self._write_context_bundle(connection, snapshot)
            # A large bundle write must not outlive the lease it began under.
            self._guard_task_write(connection, task_id, lease)
        return snapshot.model_copy(deep=True)

    def save_owned_context_with_evidence(
        self,
        context: AnalysisContext,
        *,
        lease: TaskLease,
    ) -> AnalysisContext:
        """Checkpoint write that always requires the caller's task lease."""
        if not isinstance(lease, TaskLease):
            raise ValueError("a TaskLease credential is required")
        return self.save_context_with_evidence(context, lease=lease)

    def update_task_with_context(
        self,
        context: AnalysisContext,
        *,
        status: TaskStatus,
        error: str | None = None,
        metadata: dict[str, Any] | None = None,
        lease: TaskLease | None = None,
        expected_status: TaskStatus | None = None,
    ) -> tuple[Task, AnalysisContext]:
        """Atomically advance Task status with its matching evidence/context snapshot."""
        snapshot = context.model_copy(deep=True)
        task_id = snapshot.task.task_id
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            self._guard_task_write(connection, task_id, lease)
            row = connection.execute(
                "SELECT payload FROM tasks WHERE task_id = ?",
                (task_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Unknown task: {task_id}")
            updated = Task.model_validate_json(row[0])
            if updated.target != snapshot.task.target:
                raise ValueError("Context target differs from persisted Task")
            if updated.status in (TaskStatus.COMPLETED, TaskStatus.FAILED):
                raise ValueError("Cannot overwrite a terminal task")
            if expected_status is not None and updated.status is not expected_status:
                raise ValueError(
                    "Task status changed since it was read: "
                    f"expected {expected_status.value}, "
                    f"stored {updated.status.value}"
                )
            updated.status = status
            if error is not None:
                updated.error = error
            elif status is not TaskStatus.FAILED:
                updated.error = None
            if metadata is not None:
                updated.metadata.update(metadata)
            updated.updated_at = self._next_updated_at(updated.updated_at)
            snapshot.task = updated.model_copy(deep=True)
            if status in (TaskStatus.COMPLETED, TaskStatus.FAILED):
                bind_terminal_reports(snapshot)

            connection.execute(
                "UPDATE tasks SET payload = ?, updated_at = ? WHERE task_id = ?",
                (self._payload(updated), updated.updated_at.isoformat(), task_id),
            )
            self._write_context_bundle(connection, snapshot)
            self._guard_task_write(connection, task_id, lease)
            result = updated.model_copy(deep=True), snapshot.model_copy(deep=True)
        return result

    def get_context(self, task_id: str) -> AnalysisContext | None:
        """Load a final context for API queries after process restart."""
        with self._lock, self._connect() as connection:
            row = connection.execute(
                "SELECT payload FROM contexts WHERE task_id = ?",
                (task_id,),
            ).fetchone()
        return None if row is None else AnalysisContext.model_validate_json(row[0])

    def read_task_snapshot(
        self,
        task_id: str,
    ) -> tuple[Task, AnalysisContext | None] | None:
        """Load the Task and its Context from ONE database read snapshot.

        Reading them separately can pair a Task observed mid-run with a Report
        committed after it finished; this returns a self-consistent pair or a
        clear identity error, never a mixture.
        """
        with self._lock, self._connect() as connection:
            row = connection.execute(
                """
                SELECT t.payload, c.payload
                FROM tasks AS t
                LEFT JOIN contexts AS c ON c.task_id = t.task_id
                WHERE t.task_id = ?
                """,
                (task_id,),
            ).fetchone()
        if row is None:
            return None
        task = Task.model_validate_json(row[0])
        context = (
            AnalysisContext.model_validate_json(row[1])
            if row[1] is not None else None
        )
        if context is not None:
            if context.task.task_id != task.task_id:
                raise ValueError("task/context identity mismatch")
            if context.task.target != task.target:
                raise ValueError("task/context target mismatch")
        return task, context



__all__ = ["SQLiteRepository"]
