"""Content-addressed chunk embedding cache.

The whole-repository cache in :mod:`semantic_code_index` is keyed by a corpus
fingerprint: any one-file edit invalidates every vector and forces a full paid
re-embed.  This store is keyed by the *chunk text itself* (its ``embed_input``
SHA-256), so an edit re-embeds only the changed chunks and every unchanged
function is reused across fingerprints.

It is deliberately small and fail-closed:

* a missing database is created on first write;
* a schema/identity mismatch raises instead of silently rebuilding;
* a key already stored with different bytes raises a conflict;
* callers only send the **missing** texts to the remote client, and only after
  the cache has been read successfully.

The store holds vectors as float32 little-endian blobs, which is the same
precision the NumPy matrix cache uses.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from array import array
from pathlib import Path
from typing import Any, Iterable, Sequence

__all__ = [
    "BLOCK_CACHE_SCHEMA",
    "ChunkCacheError",
    "ChunkCacheConflict",
    "ChunkCacheIdentityMismatch",
    "ChunkVectorCache",
]

BLOCK_CACHE_SCHEMA = "chunk-vectors/1"


class ChunkCacheError(RuntimeError):
    """Base class for a cache that must not be silently rebuilt."""

    def __init__(self, reason: str, *, detail: str = "") -> None:
        super().__init__(reason if not detail else f"{reason}: {detail}")
        self.reason = reason
        self.detail = detail


class ChunkCacheConflict(ChunkCacheError):
    """The same content key already maps to different vector bytes."""


class ChunkCacheIdentityMismatch(ChunkCacheError):
    """The database belongs to another schema or model identity."""


def _key(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _pack(vector: Sequence[float]) -> bytes:
    values = array("f", (float(item) for item in vector))
    return values.tobytes()


def _unpack(payload: bytes) -> list[float]:
    values = array("f")
    values.frombytes(payload)
    return [float(item) for item in values]


class ChunkVectorCache:
    """SQLite-backed ``chunk_sha256 -> float32 vector`` store."""

    def __init__(
        self,
        path: str | Path,
        *,
        identity: str,
        schema: str = BLOCK_CACHE_SCHEMA,
    ) -> None:
        self.path = Path(path)
        self.identity = str(identity or "").strip()
        if not self.identity:
            raise ChunkCacheIdentityMismatch("empty_identity")
        self.schema = str(schema)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self._conn = sqlite3.connect(str(self.path), timeout=30.0)
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._init_schema()
            self._check_identity()
        except sqlite3.DatabaseError as exc:
            raise ChunkCacheError("cache_unreadable", detail=str(exc)) from exc

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> "ChunkVectorCache":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS vectors ("
                " key TEXT PRIMARY KEY, dim INTEGER NOT NULL, vector BLOB NOT NULL)")

    def _check_identity(self) -> None:
        row = self._conn.execute(
            "SELECT value FROM meta WHERE key='schema'").fetchone()
        if row is None:
            with self._conn:
                self._conn.execute(
                    "INSERT INTO meta(key,value) VALUES('schema',?)", (self.schema,))
                self._conn.execute(
                    "INSERT INTO meta(key,value) VALUES('identity',?)", (self.identity,))
            return
        if str(row[0]) != self.schema:
            raise ChunkCacheIdentityMismatch(
                "schema_mismatch", detail=str(row[0]))
        identity_row = self._conn.execute(
            "SELECT value FROM meta WHERE key='identity'").fetchone()
        if identity_row is None or str(identity_row[0]) != self.identity:
            raise ChunkCacheIdentityMismatch(
                "identity_mismatch",
                detail="" if identity_row is None else str(identity_row[0]),
            )
        dim_row = self._conn.execute(
            "SELECT value FROM meta WHERE key='dim'").fetchone()
        if dim_row is not None and int(dim_row[0]) <= 0:
            raise ChunkCacheIdentityMismatch("invalid_dimension", detail=str(dim_row[0]))

    def _dimension(self) -> int | None:
        row = self._conn.execute(
            "SELECT value FROM meta WHERE key='dim'").fetchone()
        return None if row is None else int(row[0])

    def load(self, keys: Iterable[str]) -> dict[str, list[float]]:
        wanted = [str(key) for key in keys]
        if not wanted:
            return {}
        found: dict[str, list[float]] = {}
        for start in range(0, len(wanted), 500):
            batch = wanted[start:start + 500]
            placeholders = ",".join("?" for _ in batch)
            rows = self._conn.execute(
                f"SELECT key, vector FROM vectors WHERE key IN ({placeholders})",
                batch,
            ).fetchall()
            for key, payload in rows:
                found[str(key)] = _unpack(bytes(payload))
        return found

    def store(self, items: Iterable[tuple[str, Sequence[float]]]) -> int:
        rows = [(str(key), list(vector)) for key, vector in items]
        if not rows:
            return 0
        dims = {len(vector) for _, vector in rows}
        if len(dims) != 1 or next(iter(dims)) <= 0:
            raise ChunkCacheConflict("inconsistent_vector_dimensions")
        dim = next(iter(dims))
        existing_dim = self._dimension()
        if existing_dim is not None and existing_dim != dim:
            raise ChunkCacheConflict(
                "vector_dimension_mismatch", detail=f"{dim} != {existing_dim}")
        with self._conn:
            if existing_dim is None:
                self._conn.execute(
                    "INSERT OR REPLACE INTO meta(key,value) VALUES('dim',?)",
                    (str(dim),),
                )
            for key, vector in rows:
                packed = _pack(vector)
                current = self._conn.execute(
                    "SELECT vector FROM vectors WHERE key=?", (key,)).fetchone()
                if current is not None and bytes(current[0]) != packed:
                    raise ChunkCacheConflict("vector_conflict", detail=key)
                self._conn.execute(
                    "INSERT OR REPLACE INTO vectors(key,dim,vector) VALUES(?,?,?)",
                    (key, dim, packed),
                )
        return len(rows)

    def embed_missing(
        self,
        chunks: Sequence[tuple[str, str]],
        client: Any,
        *,
        batch_size: int = 32,
        dimension: int | None = None,
        client_kwargs: dict[str, Any] | None = None,
    ) -> tuple[list[list[float]], dict[str, Any]]:
        """Return one vector per ``(key, text)`` pair, embedding only misses."""
        if not chunks:
            return [], {
                "block_cache_hits": 0, "block_cache_misses": 0,
                "block_embed_texts": 0,
            }
        pairs = [(_key(str(text)), str(text)) for _key_value, text in chunks]
        keys = [key for key, _ in pairs]
        unique = list(dict.fromkeys(keys))
        found = self.load(unique)
        if dimension is not None:
            bad = [key for key, vector in found.items() if len(vector) != int(dimension)]
            if bad:
                raise ChunkCacheConflict(
                    "cached_vector_dimension_mismatch", detail=bad[0])
        missing_keys = [key for key in unique if key not in found]
        by_key: dict[str, str] = {key: text for key, text in pairs}
        missing_texts = [by_key[key] for key in missing_keys]
        embedded: dict[str, list[float]] = {}
        if missing_texts:
            raw = client.embed_texts(
                missing_texts,
                batch_size=max(1, min(32, int(batch_size))),
                **(client_kwargs or {}),
            )
            if len(raw) != len(missing_texts):
                raise ChunkCacheConflict(
                    "embedding_count_mismatch",
                    detail=f"{len(raw)} != {len(missing_texts)}",
                )
            for key, vector in zip(missing_keys, raw, strict=True):
                values = [float(item) for item in vector]
                if not values:
                    raise ChunkCacheConflict("empty_vector", detail=key)
                embedded[key] = values
            self.store(embedded.items())
        merged = {**found, **embedded}
        vectors = [merged[key] for key in keys]
        return vectors, {
            "block_cache_hits": len(unique) - len(missing_keys),
            "block_cache_misses": len(missing_keys),
            "block_embed_texts": len(missing_texts),
        }


def identity_for(model_tag: str, deployment_identity: str = "") -> str:
    """Stable cache identity; empty deployment remains explicit ``unknown``."""
    payload = json.dumps(
        {
            "schema": BLOCK_CACHE_SCHEMA,
            "model": str(model_tag or "unknown"),
            "deployment": str(deployment_identity or "unknown"),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()
