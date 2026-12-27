"""Persistent no-repeat reservations for one-shot course benchmark tasks.

Reservations are written before model, Docker, or target I/O. A failed or
interrupted run remains consumed because its external effects may be unknown.
Explicitly authorized, purpose-specific retest slots may be used for a consumed
identity; each is recorded as a repeat and linked to the latest prior run. The
SQLite file is local operational state, not a course result or score.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class CourseTaskAlreadyConsumed(RuntimeError):
    """Raised when a course task identity has already been reserved."""


def default_course_history_path() -> Path:
    """Return the repository-local ledger shared by course task runners."""
    repository_root = Path(__file__).resolve().parents[3]
    return repository_root / "artifacts" / "course_exam" / ".course-task-history.sqlite3"


class CourseTaskHistory:
    """Atomically reserve a dataset task and narrowly authorized retests."""

    _RETEST_AUTHORIZATIONS = frozenset({
        "user_authorized_once",
        "user_authorized_code_correction_once",
        "user_authorized_provider_telemetry_once",
        "user_authorized_context_manifest_once",
        "user_authorized_output_budget_once",
        "user_authorized_benchmark_integration_once",
        "user_authorized_course_suite_acceptance_once",
        "user_authorized_course_suite_acceptance_cybergym_retry_once",
    })

    def __init__(self, database_path: str | Path | None = None) -> None:
        self.database_path = Path(
            database_path or default_course_history_path()
        ).expanduser().absolute()
        if self.database_path.is_symlink():
            raise ValueError("course task history database must not be a symlink")

    def reserve(
        self,
        *,
        dataset: str,
        task_key: str,
        run_id: str,
        identity: dict[str, Any],
        retest_authorization: str | None = None,
        authorization_source: str | None = None,
        authorization_reason: str | None = None,
    ) -> dict[str, str]:
        """Record a one-shot reservation before model, target, or evaluator I/O.

        Consumed tasks remain blocked by default. Each explicit authorization
        scope has one slot for an exact previously consumed identity. Purpose-
        specific slots remain separate from the general retest and link to the
        latest earlier run so none can be mistaken for a fresh benchmark sample.

        ``authorization_source`` records *who* requested the retest (for example
        ``用户要求完成项目闭环与三基准接入``). It only annotates the retest
        audit trail; it cannot widen the slot's one-shot scope.
        """
        dataset_value = dataset.strip().casefold()
        task_value = task_key.strip()
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", dataset_value):
            raise ValueError("course dataset key is invalid")
        if (
            retest_authorization in {
                "user_authorized_code_correction_once",
                "user_authorized_provider_telemetry_once",
                "user_authorized_context_manifest_once",
                "user_authorized_output_budget_once",
            }
            and dataset_value != "vulngym"
        ):
            raise ValueError(
                "purpose-specific retest slots are "
                "currently limited to VulnGym"
            )
        if not task_value or len(task_value) > 512:
            raise ValueError("course task key must contain 1 to 512 characters")
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", run_id):
            raise ValueError("course run ID is invalid")
        if (
            retest_authorization is not None
            and retest_authorization not in self._RETEST_AUTHORIZATIONS
        ):
            raise ValueError("course retest authorization is invalid")
        source_value = (authorization_source or "").strip()
        if retest_authorization is not None:
            if not source_value:
                source_value = "operator_provided"
            if len(source_value) > 1024:
                raise ValueError(
                    "course retest authorization source is too long"
                )
        elif source_value:
            raise ValueError(
                "authorization source requires a retest authorization"
            )
        reason_value = (authorization_reason or "").strip()
        if retest_authorization is not None:
            if len(reason_value) > 2048:
                raise ValueError(
                    "course retest authorization reason is too long"
                )
        elif reason_value:
            raise ValueError(
                "authorization reason requires a retest authorization"
            )
        canonical_identity = json.dumps(
            identity, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
        )
        identity_sha256 = hashlib.sha256(
            canonical_identity.encode("utf-8")
        ).hexdigest()

        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(self.database_path, timeout=30.0)
        try:
            connection.execute("PRAGMA busy_timeout = 30000")
            connection.execute(
                "CREATE TABLE IF NOT EXISTS consumed_course_tasks ("
                "dataset TEXT NOT NULL, task_key TEXT NOT NULL, "
                "run_id TEXT NOT NULL, reserved_at TEXT NOT NULL, "
                "identity_sha256 TEXT NOT NULL, source TEXT NOT NULL, "
                "PRIMARY KEY (dataset, task_key))"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS course_task_retests ("
                "dataset TEXT NOT NULL, task_key TEXT NOT NULL, "
                "retest_run_id TEXT NOT NULL UNIQUE, parent_run_id TEXT NOT NULL, "
                "reserved_at TEXT NOT NULL, identity_sha256 TEXT NOT NULL, "
                "authorization TEXT NOT NULL, "
                "PRIMARY KEY (dataset, task_key))"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS course_task_retests_v2 ("
                "dataset TEXT NOT NULL, task_key TEXT NOT NULL, "
                "retest_run_id TEXT NOT NULL UNIQUE, parent_run_id TEXT NOT NULL, "
                "reserved_at TEXT NOT NULL, identity_sha256 TEXT NOT NULL, "
                "authorization TEXT NOT NULL, "
                "PRIMARY KEY (dataset, task_key, authorization))"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS course_task_retest_audit ("
                "retest_run_id TEXT NOT NULL, dataset TEXT NOT NULL, "
                "task_key TEXT NOT NULL, authorization TEXT NOT NULL, "
                "authorization_source TEXT NOT NULL, "
                "authorization_reason TEXT NOT NULL DEFAULT '', "
                "recorded_at TEXT NOT NULL, "
                "PRIMARY KEY (retest_run_id))"
            )
            audit_columns = {
                row[1] for row in connection.execute(
                    "PRAGMA table_info(course_task_retest_audit)"
                )
            }
            if "authorization_reason" not in audit_columns:
                connection.execute(
                    "ALTER TABLE course_task_retest_audit "
                    "ADD COLUMN authorization_reason TEXT NOT NULL DEFAULT ''"
                )
            connection.execute(
                "INSERT OR IGNORE INTO course_task_retests_v2 "
                "(dataset, task_key, retest_run_id, parent_run_id, reserved_at, "
                "identity_sha256, authorization) "
                "SELECT dataset, task_key, retest_run_id, parent_run_id, "
                "reserved_at, identity_sha256, authorization "
                "FROM course_task_retests"
            )
            connection.commit()
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                "SELECT run_id, identity_sha256 FROM consumed_course_tasks "
                "WHERE dataset = ? AND task_key = ?",
                (dataset_value, task_value),
            ).fetchone()
            if existing is not None:
                if retest_authorization is None:
                    connection.rollback()
                    raise CourseTaskAlreadyConsumed(
                        f"course task already consumed: {dataset_value}/{task_value}"
                    )
                if existing[1] != identity_sha256:
                    connection.rollback()
                    raise ValueError(
                        "course retest identity differs from the original reservation"
                    )
                if run_id == existing[0]:
                    connection.rollback()
                    raise ValueError("course retest must use a new run ID")
                reserved_at = datetime.now(timezone.utc).isoformat()
                parent = connection.execute(
                    "SELECT retest_run_id FROM course_task_retests_v2 "
                    "WHERE dataset = ? AND task_key = ? "
                    "ORDER BY reserved_at DESC, retest_run_id DESC LIMIT 1",
                    (dataset_value, task_value),
                ).fetchone()
                parent_run_id = parent[0] if parent is not None else existing[0]
                try:
                    connection.execute(
                        "INSERT INTO course_task_retests_v2 "
                        "(dataset, task_key, retest_run_id, parent_run_id, "
                        "reserved_at, identity_sha256, authorization) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (dataset_value, task_value, run_id, parent_run_id,
                         reserved_at, identity_sha256, retest_authorization),
                    )
                except sqlite3.IntegrityError as exc:
                    connection.rollback()
                    raise CourseTaskAlreadyConsumed(
                        f"course task already used this authorized retest slot "
                        f"({retest_authorization}): {dataset_value}/{task_value}"
                    ) from exc
                connection.execute(
                    "INSERT INTO course_task_retest_audit "
                    "(retest_run_id, dataset, task_key, authorization, "
                    "authorization_source, authorization_reason, recorded_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (run_id, dataset_value, task_value, retest_authorization,
                     source_value, reason_value, reserved_at),
                )
                connection.commit()
                return {
                    "dataset": dataset_value,
                    "task_key": task_value,
                    "run_id": run_id,
                    "parent_run_id": parent_run_id,
                    "reserved_at": reserved_at,
                    "identity_sha256": identity_sha256,
                    "authorization": retest_authorization,
                    "authorization_source": source_value,
                    "authorization_reason": reason_value,
                    "state": "retest_consumed_before_execution",
                }
            if retest_authorization is not None:
                connection.rollback()
                raise ValueError(
                    "course retest requires a previously consumed task identity"
                )
            reserved_at = datetime.now(timezone.utc).isoformat()
            connection.execute(
                "INSERT INTO consumed_course_tasks "
                "(dataset, task_key, run_id, reserved_at, identity_sha256, source) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (dataset_value, task_value, run_id, reserved_at,
                 identity_sha256, "runner_preflight"),
            )
            connection.commit()
            return {
                "dataset": dataset_value,
                "task_key": task_value,
                "run_id": run_id,
                "reserved_at": reserved_at,
                "identity_sha256": identity_sha256,
                "state": "consumed_before_execution",
            }
        except BaseException:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.close()

    def mark_historically_consumed(
        self,
        *,
        dataset: str,
        task_key: str,
        run_id: str,
        identity: dict[str, Any],
        source: str,
    ) -> None:
        """Import a verified prior run into the no-repeat ledger once."""
        dataset_value = dataset.strip().casefold()
        task_value = task_key.strip()
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", dataset_value):
            raise ValueError("course dataset key is invalid")
        if not task_value or len(task_value) > 512:
            raise ValueError("course task key must contain 1 to 512 characters")
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", run_id):
            raise ValueError("course run ID is invalid")
        source_value = source.strip()
        if not source_value or len(source_value) > 1024:
            raise ValueError("history source must contain 1 to 1024 characters")
        identity_sha256 = hashlib.sha256(json.dumps(
            identity, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
        ).encode("utf-8")).hexdigest()
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(self.database_path, timeout=30.0)
        try:
            connection.execute("PRAGMA busy_timeout = 30000")
            connection.execute(
                "CREATE TABLE IF NOT EXISTS consumed_course_tasks ("
                "dataset TEXT NOT NULL, task_key TEXT NOT NULL, "
                "run_id TEXT NOT NULL, reserved_at TEXT NOT NULL, "
                "identity_sha256 TEXT NOT NULL, source TEXT NOT NULL, "
                "PRIMARY KEY (dataset, task_key))"
            )
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                "SELECT identity_sha256 FROM consumed_course_tasks "
                "WHERE dataset = ? AND task_key = ?",
                (dataset_value, task_value),
            ).fetchone()
            if existing is not None:
                if existing[0] != identity_sha256:
                    raise ValueError(
                        "historical course task identity conflicts with ledger"
                    )
                connection.commit()
                return
            connection.execute(
                "INSERT INTO consumed_course_tasks "
                "(dataset, task_key, run_id, reserved_at, identity_sha256, source) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (dataset_value, task_value, run_id,
                 datetime.now(timezone.utc).isoformat(), identity_sha256,
                 source_value),
            )
            connection.commit()
        except BaseException:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.close()


__all__ = [
    "CourseTaskAlreadyConsumed", "CourseTaskHistory",
    "default_course_history_path",
]
