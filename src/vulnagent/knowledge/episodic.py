"""Episodic memory (plan section 6.5): cross-task situational memory.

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

Retrieval is BM25-ranked over an FTS5 virtual table when the running
SQLite has FTS5 (built-in in CPython wheels); otherwise it degrades to a
documented LIKE scan. Retrieval results are "suggestions to look at
first", never conclusions: the loop must re-verify before using them.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

KINDS = ("falsified_hypothesis", "harness_pitfall",
         "false_positive_pattern", "success_path")

_DDL = """
CREATE TABLE IF NOT EXISTS episodes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL,
  task_id TEXT NOT NULL DEFAULT '',
  summary TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '',
  evidence_refs TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL
);
CREATE VIRTUAL TABLE IF NOT EXISTS episodes_fts USING fts5(
  kind, summary, detail, content='episodes', content_rowid='id'
);
"""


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


class EpisodicMemoryError(RuntimeError):
    """DB access or payload validation failed."""


class EpisodicMemory:
    """Versioned, reviewable, clearable episodic memory (plan 6.5.2)."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = Path(db_path) if db_path else Path("episodic.db")
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path))
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.executescript(_DDL)
        self._conn.commit()
        self._fts = self._has_fts5()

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

    def add(self, *, kind: str, summary: str, detail: str = "",
            task_id: str = "", evidence_refs: list[str] | None = None) -> int:
        if kind not in KINDS:
            raise EpisodicMemoryError(
                f"kind must be one of {KINDS}, got {kind!r}"
            )
        if not summary.strip():
            raise EpisodicMemoryError("summary must be non-empty")
        import json

        refs = json.dumps(evidence_refs or [], ensure_ascii=False)
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        cur = self._conn.execute(
            "INSERT INTO episodes (kind, task_id, summary, detail, "
            "evidence_refs, created_at) VALUES (?,?,?,?,?,?)",
            (kind, task_id, summary, detail, refs, now),
        )
        self._conn.execute(
            "INSERT INTO episodes_fts (rowid, kind, summary, detail) "
            "VALUES (?,?,?,?)",
            (cur.lastrowid, kind, summary, detail),
        )
        self._conn.commit()
        return int(cur.lastrowid)

    def search(self, query: str, *, kind: str | None = None,
               top_k: int = 5) -> list[Episode]:
        """BM25-ranked suggestions; results are leads, not conclusions."""
        if not query.strip():
            return []
        top_k = max(1, min(top_k, 20))
        if self._fts:
            sql = (
                "SELECT e.id, e.kind, e.task_id, e.summary, e.detail, "
                "e.evidence_refs, e.created_at, "
                "bm25(episodes_fts) AS score "
                "FROM episodes_fts JOIN episodes e ON "
                "episodes_fts.rowid = e.id "
                "WHERE episodes_fts MATCH ? "
            )
            args: list[str] = [self._match_expr(query)]
            if kind:
                sql += "AND e.kind = ? "
                args.append(kind)
            sql += "ORDER BY score LIMIT ?"
            args.append(str(top_k))
        else:
            # Documented degradation: LIKE scan when FTS5 is unavailable.
            like = f"%{query}%"
            sql = (
                "SELECT id, kind, task_id, summary, detail, evidence_refs, "
                "created_at, 0.0 AS score FROM episodes WHERE "
                "summary LIKE ? OR detail LIKE ? "
            )
            args = [like, like]
            if kind:
                sql += "AND kind = ? "
                args.append(kind)
            sql += "ORDER BY id DESC LIMIT ?"
            args.append(str(top_k))
        import json

        episodes = []
        for row in self._conn.execute(sql, args):
            episodes.append(
                Episode(
                    id=int(row[0]), kind=row[1], task_id=row[2],
                    summary=row[3], detail=row[4],
                    evidence_refs=json.loads(row[5] or "[]"),
                    created_at=row[6], score=float(row[7]),
                )
            )
        return episodes

    @staticmethod
    def _match_expr(query: str) -> str:
        """Quote bare terms for FTS5 MATCH (safe subset of FTS5 syntax)."""
        import re

        terms = [t for t in re.split(r"\s+", query.strip()) if t]
        return " OR ".join(f'"{t}"' for t in terms)

    def count(self) -> int:
        row = self._conn.execute("SELECT COUNT(*) FROM episodes").fetchone()
        return int(row[0])

    def close(self) -> None:
        self._conn.close()
