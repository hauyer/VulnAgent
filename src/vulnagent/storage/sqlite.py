"""Small SQLite repository adapter for tasks, evidence and final contexts."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

from vulnagent.contracts import AnalysisContext, Evidence, Target, Task, TaskStatus
from vulnagent.contracts.common import utc_now
from vulnagent.utils.ids import new_task_id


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
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10)
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 10000")
        return connection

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
                    lease_until REAL NOT NULL
                );
                """
            )

    def acquire_task_lease(
        self,
        task_id: str,
        owner_id: str,
        *,
        lease_seconds: float = 300.0,
    ) -> bool:
        """Atomically acquire an execution lease or take over an expired one."""
        if not owner_id or lease_seconds <= 0:
            raise ValueError("owner_id and positive lease_seconds are required")
        now = time.time()
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            cursor = connection.execute(
                """
                INSERT INTO task_leases(task_id, owner_id, lease_until)
                VALUES (?, ?, ?)
                ON CONFLICT(task_id) DO UPDATE SET
                    owner_id = excluded.owner_id,
                    lease_until = excluded.lease_until
                WHERE task_leases.lease_until <= ?
                """,
                (task_id, owner_id, now + lease_seconds, now),
            )
            return cursor.rowcount == 1

    def refresh_task_lease(
        self,
        task_id: str,
        owner_id: str,
        *,
        lease_seconds: float = 300.0,
    ) -> bool:
        """Extend a still-owned lease; an expired lease cannot be revived."""
        if lease_seconds <= 0:
            raise ValueError("lease_seconds must be positive")
        now = time.time()
        with self._lock, self._connect() as connection:
            cursor = connection.execute(
                """
                UPDATE task_leases SET lease_until = ?
                WHERE task_id = ? AND owner_id = ? AND lease_until > ?
                """,
                (now + lease_seconds, task_id, owner_id, now),
            )
            return cursor.rowcount == 1

    def release_task_lease(self, task_id: str, owner_id: str) -> bool:
        """Release only the lease still owned by this execution."""
        with self._lock, self._connect() as connection:
            cursor = connection.execute(
                "DELETE FROM task_leases WHERE task_id = ? AND owner_id = ?",
                (task_id, owner_id),
            )
            return cursor.rowcount == 1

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

    def update_task(
        self,
        task_id: str,
        *,
        status: TaskStatus | None = None,
        error: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> Task:
        """Update a task snapshot under one SQLite transaction."""
        with self._lock, self._connect() as connection:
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
            updated.updated_at = utc_now()
            connection.execute(
                "UPDATE tasks SET payload = ?, updated_at = ? WHERE task_id = ?",
                (self._payload(updated), updated.updated_at.isoformat(), task_id),
            )
        return updated.model_copy(deep=True)

    def replace_metadata(
        self,
        task_id: str,
        metadata: dict[str, Any],
    ) -> Task:
        """Replace the complete metadata map under one transaction.

        Mirrors ``InMemoryTaskManager.replace_metadata``; ``update_task``
        only merges, so key removal needs this explicit narrow method.
        """
        with self._lock, self._connect() as connection:
            row = connection.execute(
                "SELECT payload FROM tasks WHERE task_id = ?",
                (task_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Unknown task: {task_id}")
            updated = Task.model_validate_json(row[0])
            updated.metadata = dict(metadata)
            updated.updated_at = utc_now()
            connection.execute(
                "UPDATE tasks SET payload = ?, updated_at = ? WHERE task_id = ?",
                (self._payload(updated), updated.updated_at.isoformat(), task_id),
            )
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

    def save_context(self, context: AnalysisContext) -> AnalysisContext:
        """Persist the complete API-facing analysis aggregate."""
        snapshot = context.model_copy(deep=True)
        with self._lock, self._connect() as connection:
            connection.execute(
                """
                INSERT INTO contexts(task_id, payload, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(task_id) DO UPDATE SET
                    payload = excluded.payload,
                    updated_at = excluded.updated_at
                """,
                (
                    snapshot.task.task_id,
                    self._payload(snapshot),
                    snapshot.task.updated_at.isoformat(),
                ),
            )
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
    ) -> AnalysisContext:
        """Atomically persist a context and every Evidence object it references.

        The regular repository ports keep Evidence and Context independently
        usable. The formal SQLite composition also implements this stronger
        progress boundary so a process restart cannot observe an Evidence row
        without its matching Context link, or a Context link without its row.
        Conflicting IDs and semantic deduplication to another ID fail the whole
        transaction instead of silently producing dangling references.
        """
        snapshot = context.model_copy(deep=True)
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            self._write_context_bundle(connection, snapshot)
        return snapshot.model_copy(deep=True)

    def update_task_with_context(
        self,
        context: AnalysisContext,
        *,
        status: TaskStatus,
        error: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> tuple[Task, AnalysisContext]:
        """Atomically advance Task status with its matching evidence/context snapshot."""
        snapshot = context.model_copy(deep=True)
        task_id = snapshot.task.task_id
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT payload FROM tasks WHERE task_id = ?",
                (task_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Unknown task: {task_id}")
            updated = Task.model_validate_json(row[0])
            if updated.target != snapshot.task.target:
                raise ValueError("Context target differs from persisted Task")
            updated.status = status
            if error is not None:
                updated.error = error
            elif status is not TaskStatus.FAILED:
                updated.error = None
            if metadata is not None:
                updated.metadata.update(metadata)
            updated.updated_at = utc_now()
            snapshot.task = updated.model_copy(deep=True)

            connection.execute(
                "UPDATE tasks SET payload = ?, updated_at = ? WHERE task_id = ?",
                (self._payload(updated), updated.updated_at.isoformat(), task_id),
            )
            self._write_context_bundle(connection, snapshot)
        return updated.model_copy(deep=True), snapshot.model_copy(deep=True)

    def get_context(self, task_id: str) -> AnalysisContext | None:
        """Load a final context for API queries after process restart."""
        with self._lock, self._connect() as connection:
            row = connection.execute(
                "SELECT payload FROM contexts WHERE task_id = ?",
                (task_id,),
            ).fetchone()
        return None if row is None else AnalysisContext.model_validate_json(row[0])


__all__ = ["SQLiteRepository"]
