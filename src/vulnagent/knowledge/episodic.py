"""Episodic memory (plan section 6.5 / WP5): cross-task situational memory.

SQLite-backed, offline-only (NO external embedding APIs — the research
containers are network-isolated). Four record kinds map directly to the
plan:

  * falsified_hypothesis  — a hypothesis that was disproved, WITH its
    falsification evidence (the loop's fuel, section 6.7).
  * harness_pitfall       — build/harness quirks of a target (e.g. "entity
    resolution is lazy, harness must force values").
  * false_positive_pattern— a class of results that proved unreachable in a
    project (e.g. "CodeQL result X not reachable here").
  * success_path          — a path that worked (seed strategy, tool combo).

WP5 additions (dev doc 2026-10-13 section WP5):

  * every entry carries a ``scope`` (target snapshot / CWE / functions /
    tools) and ``source_id`` (source identity) so retrieval is keyed and
    scoped, and results stay *leads*, never conclusions;
  * a ``status`` lifecycle (active / superseded / withdrawn) with
    ``parent_id`` linking a correction back to the original entry — the
    original is never deleted, correction history is preserved;
  * search defaults to active entries only; a withdrawn/superseded entry
    surfaces through its replacement or via ``history()``.

Retrieval is BM25-ranked over an FTS5 virtual table when the running
SQLite has FTS5 (built-in in CPython wheels); otherwise it degrades to a
documented LIKE scan.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

KINDS = ("falsified_hypothesis", "harness_pitfall",
         "false_positive_pattern", "success_path")

STATUS_ACTIVE = "active"
STATUS_SUPERSEDED = "superseded"
STATUS_WITHDRAWN = "withdrawn"
STATUSES = (STATUS_ACTIVE, STATUS_SUPERSEDED, STATUS_WITHDRAWN)

_DDL = """
CREATE TABLE IF NOT EXISTS episodes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL,
  task_id TEXT NOT NULL DEFAULT '',
  summary TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '',
  evidence_refs TEXT NOT NULL DEFAULT '[]',
  scope_json TEXT NOT NULL DEFAULT '{}',
  source_id TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  parent_id INTEGER,
  created_at TEXT NOT NULL
);
CREATE VIRTUAL TABLE IF NOT EXISTS episodes_fts USING fts5(
  kind, summary, detail
);
"""

_OLD_COLUMNS = ("id", "kind", "task_id", "summary", "detail",
                "evidence_refs", "created_at")


@dataclass(frozen=True, slots=True)
class Episode:
    """One episodic memory entry returned by search (suggestion only)."""

    id: int
    kind: str
    task_id: str
    summary: str
    detail: str
    evidence_refs: list[str]
    created_at: str
    score: float = 0.0
    scope: dict[str, Any] = field(default_factory=dict)
    source_id: str = ""
    status: str = STATUS_ACTIVE
    parent_id: int | None = None


class EpisodicMemoryError(RuntimeError):
    """DB access or payload validation failed."""


class EpisodicMemory:
    """Versioned, reviewable, clearable episodic memory (plan 6.5.2 / WP5)."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = Path(db_path) if db_path else Path("episodic.db")
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path))
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.executescript(_DDL)
        self._migrate_if_needed()
        self._rebuild_fts_if_external()
        self._conn.commit()
        self._fts = self._has_fts5()

    def _rebuild_fts_if_external(self) -> None:
        """Older builds used ``content='episodes'`` (external content) FTS5
        tables, which do not support UPDATE and silently desync.  Rebuild as
        a standalone FTS5 table and backfill every row."""
        row = self._conn.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='episodes_fts'"
        ).fetchone()
        if row and "content='episodes'" in (row[0] or ""):
            self._conn.execute("DROP TABLE episodes_fts")
            self._conn.executescript(_DDL)
            rows = self._conn.execute(
                "SELECT id, kind, summary, detail FROM episodes"
            ).fetchall()
            for episode_id, kind, summary, detail in rows:
                self._conn.execute(
                    "INSERT INTO episodes_fts (rowid, kind, summary, detail) "
                    "VALUES (?,?,?,?)",
                    (episode_id, kind, summary, detail),
                )

    # ------------------------------------------------------------------ #
    # schema migration (pre-WP5 DBs)
    # ------------------------------------------------------------------ #
    def _migrate_if_needed(self) -> None:
        cols = {
            row[1] for row in self._conn.execute("PRAGMA table_info(episodes)")
        }
        if cols >= {"scope_json", "source_id", "status", "parent_id"}:
            return
        if cols < set(_OLD_COLUMNS):
            raise EpisodicMemoryError(
                "episodes table has an unexpected schema; refusing to guess"
            )
        for column, ddl in (
            ("scope_json", "TEXT NOT NULL DEFAULT '{}'"),
            ("source_id", "TEXT NOT NULL DEFAULT ''"),
            ("status", "TEXT NOT NULL DEFAULT 'active'"),
            ("parent_id", "INTEGER"),
        ):
            if column not in cols:
                self._conn.execute(
                    f"ALTER TABLE episodes ADD COLUMN {column} {ddl}"
                )

    def _has_fts5(self) -> bool:
        row = self._conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='episodes_fts'"
        ).fetchone()
        return bool(row)

    def clear(self) -> None:
        """Reviewable/clearable (plan: prevent wrong-experience pollution)."""
        self._conn.execute("DELETE FROM episodes")
        self._conn.execute("DELETE FROM episodes_fts")
        self._conn.commit()

    # ------------------------------------------------------------------ #
    # writes
    # ------------------------------------------------------------------ #
    def add(
        self,
        *,
        kind: str,
        summary: str,
        detail: str = "",
        task_id: str = "",
        evidence_refs: list[str] | None = None,
        scope: dict[str, Any] | None = None,
        source_id: str = "",
        status: str = STATUS_ACTIVE,
        parent_id: int | None = None,
    ) -> int:
        if kind not in KINDS:
            raise EpisodicMemoryError(
                f"kind must be one of {KINDS}, got {kind!r}"
            )
        if not summary.strip():
            raise EpisodicMemoryError("summary must be non-empty")
        if status not in STATUSES:
            raise EpisodicMemoryError(
                f"status must be one of {STATUSES}, got {status!r}"
            )
        refs = json.dumps(evidence_refs or [], ensure_ascii=False)
        scope_json = json.dumps(scope or {}, ensure_ascii=False)
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        cur = self._conn.execute(
            "INSERT INTO episodes (kind, task_id, summary, detail, "
            "evidence_refs, scope_json, source_id, status, parent_id, "
            "created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (kind, task_id, summary, detail, refs, scope_json,
             source_id, status, parent_id, now),
        )
        self._conn.execute(
            "INSERT INTO episodes_fts (rowid, kind, summary, detail) "
            "VALUES (?,?,?,?)",
            (cur.lastrowid, kind, summary, detail),
        )
        self._conn.commit()
        return int(cur.lastrowid)

    def withdraw(self, episode_id: int, *, reason: str = "",
                 replacement_kind: str | None = None,
                 replacement_summary: str | None = None,
                 replacement_detail: str = "") -> int | None:
        """Mark an entry withdrawn and (optionally) add its replacement.

        The original row is preserved (with ``parent_id=None`` history);
        returns the replacement id when one is written, else None.
        """
        self._conn.execute(
            "UPDATE episodes SET status=? WHERE id=?", (STATUS_WITHDRAWN, episode_id)
        )
        self._refresh_fts_row(episode_id)
        if replacement_summary is None:
            self._conn.commit()
            return None
        return self.add(
            kind=replacement_kind or "harness_pitfall",
            summary=replacement_summary,
            detail=replacement_detail,
            parent_id=episode_id,
            status=STATUS_ACTIVE,
            scope=self.get(episode_id).scope if self.get(episode_id) else None,
            source_id=self.get(episode_id).source_id if self.get(episode_id) else "",
        )

    def _refresh_fts_row(self, episode_id: int) -> None:
        row = self._conn.execute(
            "SELECT kind, summary, detail FROM episodes WHERE id=?", (episode_id,)
        ).fetchone()
        if row:
            self._conn.execute(
                "UPDATE episodes_fts SET kind=?, summary=?, detail=? WHERE rowid=?",
                (row[0], row[1], row[2], episode_id),
            )

    def _update_fts(self, episode_id: int) -> None:
        row = self._conn.execute(
            "SELECT kind, summary, detail FROM episodes WHERE id=?", (episode_id,)
        ).fetchone()
        if row:
            self._conn.execute(
                "INSERT INTO episodes_fts (rowid, kind, summary, detail) "
                "VALUES (?,?,?,?)",
                (episode_id, row[0], row[1], row[2]),
            )

    # ------------------------------------------------------------------ #
    # reads
    # ------------------------------------------------------------------ #
    def get(self, episode_id: int) -> Episode | None:
        row = self._conn.execute(
            "SELECT id, kind, task_id, summary, detail, evidence_refs, "
            "created_at, scope_json, source_id, status, parent_id "
            "FROM episodes WHERE id=?", (episode_id,)
        ).fetchone()
        return _row_to_episode(row) if row else None

    def search(self, query: str, *, kind: str | None = None,
               top_k: int = 5, include_inactive: bool = False,
               scope: dict[str, Any] | None = None) -> list[Episode]:
        """BM25-ranked suggestions; results are leads, not conclusions.

        Active entries only by default; ``include_inactive=True`` also
        returns withdrawn/superseded rows (for audit).  ``scope`` narrows
        by JSON equality on the given keys when provided.
        """
        if not query.strip():
            return []
        top_k = max(1, min(top_k, 20))
        clauses: list[str] = []
        args: list[Any] = []
        if self._fts:
            select = (
                "SELECT e.id, e.kind, e.task_id, e.summary, e.detail, "
                "e.evidence_refs, e.created_at, e.scope_json, e.source_id, "
                "e.status, e.parent_id, bm25(episodes_fts) AS score "
                "FROM episodes_fts JOIN episodes e ON "
                "episodes_fts.rowid = e.id "
            )
            clauses.append("episodes_fts MATCH ?")
            args.append(self._match_expr(query))
        else:
            select = (
                "SELECT id, kind, task_id, summary, detail, evidence_refs, "
                "created_at, scope_json, source_id, status, parent_id, "
                "0.0 AS score FROM episodes "
            )
            like = f"%{query}%"
            clauses.append("(summary LIKE ? OR detail LIKE ?)")
            args.extend([like, like])
        if kind:
            clauses.append("e.kind = ?" if self._fts else "kind = ?")
            args.append(kind)
        if not include_inactive:
            clauses.append("e.status = ?" if self._fts else "status = ?")
            args.append(STATUS_ACTIVE)
        for key, value in (scope or {}).items():
            clauses.append(
                "json_extract(e.scope_json, ?) = ?"
                if self._fts
                else "json_extract(scope_json, ?) = ?"
            )
            args.extend([f"$.{key}", _scope_value(value)])
        sql = select
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY score LIMIT ?"
        args.append(str(top_k))
        episodes = []
        for row in self._conn.execute(sql, args):
            episodes.append(_row_to_episode(row))
        return episodes

    def history(self, kind: str | None = None) -> list[Episode]:
        """All entries incl. withdrawn/superseded, newest first (audit)."""
        sql = (
            "SELECT id, kind, task_id, summary, detail, evidence_refs, "
            "created_at, scope_json, source_id, status, parent_id, 0.0 AS score "
            "FROM episodes "
        )
        args: list[Any] = []
        if kind:
            sql += "WHERE kind = ? "
            args.append(kind)
        sql += "ORDER BY id DESC"
        return [_row_to_episode(r) for r in self._conn.execute(sql, args)]

    @staticmethod
    def _match_expr(query: str) -> str:
        """Quote bare terms for FTS5 MATCH (safe subset of FTS5 syntax)."""
        import re

        terms = [t for t in re.split(r"\s+", query.strip()) if t]
        return " OR ".join(f'"{t}"' for t in terms)

    def count(self, active_only: bool = True) -> int:
        if active_only:
            row = self._conn.execute(
                "SELECT COUNT(*) FROM episodes WHERE status = ?",
                (STATUS_ACTIVE,),
            ).fetchone()
        else:
            row = self._conn.execute("SELECT COUNT(*) FROM episodes").fetchone()
        return int(row[0])

    def close(self) -> None:
        self._conn.close()


def _row_to_episode(row: sqlite3.Row | tuple) -> Episode:
    # row layout: id, kind, task_id, summary, detail, evidence_refs,
    # created_at, scope_json, source_id, status, parent_id, [score]
    evidence_refs = json.loads(row[5] or "[]")
    scope = json.loads(row[7] or "{}")
    score = float(row[11]) if len(row) > 11 else 0.0
    return Episode(
        id=int(row[0]),
        kind=row[1],
        task_id=row[2] or "",
        summary=row[3],
        detail=row[4] or "",
        evidence_refs=evidence_refs,
        created_at=row[6],
        score=score,
        scope=scope,
        source_id=row[8] or "",
        status=row[9] or STATUS_ACTIVE,
        parent_id=row[10] if row[10] is not None else None,
    )


def _scope_value(value: Any) -> str:
    """Serialize a scope value for json_extract equality: scalars compare by
    their string form, arrays/dicts by their canonical JSON (SQLite's
    json_extract returns arrays as JSON text)."""
    if isinstance(value, (list, dict)):
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    return str(value)


__all__ = [
    "KINDS",
    "STATUS_ACTIVE",
    "STATUS_SUPERSEDED",
    "STATUS_WITHDRAWN",
    "STATUSES",
    "Episode",
    "EpisodicMemory",
    "EpisodicMemoryError",
]
