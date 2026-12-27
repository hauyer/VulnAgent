"""Small bounded SQLite cache for reusable, non-authoritative research memos.

This cache is deliberately separate from Task/Evidence storage. It stores only
derived results that are safe to recompute and never serves as security
evidence or as a vulnerability verdict.
"""

from __future__ import annotations

import json
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator


class ResearchMemoCache:
    """A TTL cache with hard limits on entry count and serialized payload size."""

    def __init__(
        self,
        path: str | Path,
        *,
        max_entries: int = 128,
        max_total_bytes: int = 2 * 1024 * 1024,
        max_entry_bytes: int = 64 * 1024,
        max_database_bytes: int = 3 * 1024 * 1024,
    ) -> None:
        if (
            max_entries < 1 or max_total_bytes < 1 or max_entry_bytes < 1
            or max_database_bytes < 1
        ):
            raise ValueError("research memo cache limits must be positive")
        if max_entry_bytes > max_total_bytes:
            raise ValueError("max_entry_bytes cannot exceed max_total_bytes")
        self.path = Path(path)
        self.max_entries = max_entries
        self.max_total_bytes = max_total_bytes
        self.max_entry_bytes = max_entry_bytes
        self.max_database_bytes = max_database_bytes

    def get(self, namespace: str, key: str) -> dict[str, Any] | None:
        """Return an unexpired JSON object, deleting an expired entry."""
        if not namespace or len(namespace) > 64 or not key or len(key) > 128:
            return None
        now = int(time.time())
        try:
            with self._connection() as connection:
                connection.execute("DELETE FROM memo WHERE expires_at <= ?", (now,))
                row = connection.execute(
                    "SELECT payload FROM memo WHERE namespace = ? AND memo_key = ?",
                    (namespace, key),
                ).fetchone()
        except (OSError, sqlite3.Error):
            return None
        self._compact_if_needed()
        if row is None:
            return None
        try:
            payload = json.loads(row[0])
        except (TypeError, ValueError):
            self.delete(namespace, key)
            return None
        return payload if isinstance(payload, dict) else None

    def put(
        self,
        namespace: str,
        key: str,
        payload: dict[str, Any],
        *,
        ttl_seconds: int,
    ) -> bool:
        """Store a bounded JSON object; return false when it exceeds limits."""
        if (
            not namespace or len(namespace) > 64 or not key or len(key) > 128
            or ttl_seconds <= 0
        ):
            return False
        try:
            encoded = json.dumps(
                payload, ensure_ascii=False, sort_keys=True,
                separators=(",", ":"), allow_nan=False,
            )
        except (TypeError, ValueError):
            return False
        size = len(encoded.encode("utf-8"))
        if size > self.max_entry_bytes:
            return False
        now = int(time.time())
        try:
            with self._connection() as connection:
                connection.execute("BEGIN IMMEDIATE")
                connection.execute(
                    "DELETE FROM memo WHERE expires_at <= ?", (now,),
                )
                connection.execute(
                    "DELETE FROM memo WHERE namespace = ? AND memo_key = ?",
                    (namespace, key),
                )
                connection.execute(
                    "INSERT INTO memo(namespace, memo_key, payload, updated_at, "
                    "expires_at, size_bytes) VALUES (?, ?, ?, ?, ?, ?)",
                    (namespace, key, encoded, now, now + ttl_seconds, size),
                )
                while True:
                    count, total = connection.execute(
                        "SELECT COUNT(*), COALESCE(SUM(size_bytes), 0) FROM memo"
                    ).fetchone()
                    if count <= self.max_entries and total <= self.max_total_bytes:
                        break
                    oldest = connection.execute(
                        "SELECT namespace, memo_key FROM memo "
                        "ORDER BY updated_at ASC, namespace ASC, memo_key ASC LIMIT 1"
                    ).fetchone()
                    if oldest is None:
                        break
                    connection.execute(
                        "DELETE FROM memo WHERE namespace = ? AND memo_key = ?",
                        oldest,
                    )
                stored = connection.execute(
                    "SELECT 1 FROM memo WHERE namespace = ? AND memo_key = ?",
                    (namespace, key),
                ).fetchone()
        except (OSError, sqlite3.Error):
            return False
        self._compact_if_needed()
        return stored is not None

    def delete(self, namespace: str, key: str) -> None:
        """Remove one memo."""
        try:
            with self._connection() as connection:
                connection.execute(
                    "DELETE FROM memo WHERE namespace = ? AND memo_key = ?",
                    (namespace, key),
                )
        except (OSError, sqlite3.Error):
            return
        self._compact_if_needed()

    def _connect(self) -> sqlite3.Connection:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(self.path, timeout=5.0)
        connection.execute("PRAGMA busy_timeout = 5000")
        connection.execute(
            "CREATE TABLE IF NOT EXISTS memo ("
            "namespace TEXT NOT NULL, memo_key TEXT NOT NULL, payload TEXT NOT NULL, "
            "updated_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, "
            "size_bytes INTEGER NOT NULL, PRIMARY KEY(namespace, memo_key))"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS memo_expiry ON memo(expires_at)"
        )
        return connection

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        connection = self._connect()
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _compact_if_needed(self) -> None:
        """Keep SQLite page overhead bounded after TTL or LRU eviction."""
        try:
            if self.path.stat().st_size <= self.max_database_bytes:
                return
            connection = self._connect()
            try:
                connection.commit()
                connection.execute("VACUUM")
                connection.commit()
            finally:
                connection.close()
        except (OSError, sqlite3.Error):
            # A memo is an optimization. A concurrent reader/writer may defer
            # compaction, but payload count and bytes remain logically bounded.
            return


__all__ = ["ResearchMemoCache"]
