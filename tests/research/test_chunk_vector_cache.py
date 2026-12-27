"""Content-addressed chunk cache: one changed chunk costs one new vector."""

from __future__ import annotations

import pytest

from vulnagent.research.chunk_vector_cache import (
    ChunkCacheConflict,
    ChunkCacheIdentityMismatch,
    ChunkVectorCache,
    identity_for,
)


class _Client:
    def __init__(self) -> None:
        self.calls: list[list[str]] = []

    def embed_texts(self, texts, *, batch_size: int = 32):
        self.calls.append(list(texts))
        return [[float(len(text)), 1.0] for text in texts]


def _cache(tmp_path, identity: str = "model-a") -> ChunkVectorCache:
    return ChunkVectorCache(tmp_path / "blocks.sqlite3", identity=identity)


def test_only_changed_chunk_is_embedded(tmp_path) -> None:
    cache = _cache(tmp_path)
    client = _Client()
    first = [("a", "alpha body"), ("b", "beta body"), ("c", "gamma body")]
    vectors, stats = cache.embed_missing(first, client)
    assert len(vectors) == 3
    assert stats["block_cache_hits"] == 0
    assert stats["block_cache_misses"] == 3
    assert client.calls == [["alpha body", "beta body", "gamma body"]]

    second = [("a", "alpha body"), ("b", "beta body changed"), ("c", "gamma body")]
    vectors2, stats2 = cache.embed_missing(second, client)
    assert vectors2[0] == vectors[0]
    assert vectors2[1] != vectors[1]
    assert stats2["block_cache_hits"] == 2
    assert stats2["block_cache_misses"] == 1
    assert client.calls[-1] == ["beta body changed"]


def test_same_content_key_is_reused_under_a_different_path(tmp_path) -> None:
    cache = _cache(tmp_path)
    client = _Client()
    cache.embed_missing([("a", "same body")], client)
    cache.embed_missing([("b", "same body")], client)
    assert len(client.calls) == 1


def test_identity_mismatch_is_reported_not_rebuilt(tmp_path) -> None:
    cache = _cache(tmp_path)
    cache.close()
    with pytest.raises(ChunkCacheIdentityMismatch, match="identity_mismatch"):
        _cache(tmp_path, identity="model-b")


def test_conflicting_vector_for_same_key_is_rejected(tmp_path) -> None:
    cache = _cache(tmp_path)
    cache.store([("a", [1.0, 2.0])])
    with pytest.raises(ChunkCacheConflict, match="vector_conflict"):
        cache.store([("a", [9.0, 9.0])])


def test_dimension_mismatch_is_rejected(tmp_path) -> None:
    cache = _cache(tmp_path)
    cache.store([("a", [1.0, 2.0])])
    with pytest.raises(ChunkCacheConflict, match="vector_dimension_mismatch"):
        cache.store([("b", [1.0, 2.0, 3.0])])


def test_identity_is_stable_and_explicit_about_unknown_deployment() -> None:
    assert identity_for("bge-m3") == identity_for("bge-m3", "")
    assert identity_for("bge-m3") != identity_for("bge-m3", "image@sha256:abc")
