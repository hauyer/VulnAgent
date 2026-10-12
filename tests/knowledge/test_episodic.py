"""Episodic memory: offline sqlite store, BM25-or-LIKE retrieval."""

from __future__ import annotations

from pathlib import Path

from vulnagent.knowledge.episodic import KINDS, EpisodicMemory, EpisodicMemoryError


class TestEpisodicMemory:
    def test_add_and_count(self, tmp_path: Path) -> None:
        mem = EpisodicMemory(tmp_path / "ep.db")
        try:
            assert mem.count() == 0
            eid = mem.add(
                kind="harness_pitfall",
                summary="entity resolution is lazy; harness must force values",
                detail="xml parser only touches entities on access",
                task_id="t1",
                evidence_refs=["ev://1"],
            )
            assert eid >= 1
            assert mem.count() == 1
        finally:
            mem.close()

    def test_search_ranked(self, tmp_path: Path) -> None:
        mem = EpisodicMemory(tmp_path / "ep.db")
        try:
            mem.add(kind="falsified_hypothesis",
                    summary="buffer overrun in length field",
                    detail="assumed len+1 mismatch, disproved by instrument")
            mem.add(kind="harness_pitfall",
                    summary="lazy entity resolution needs forced access",
                    detail="force values in harness body")
            hits = mem.search("length field overrun", top_k=5)
            assert hits, "expected at least one hit"
            assert hits[0].kind == "falsified_hypothesis"
            assert hits[0].score <= 0  # bm25: lower is better
        finally:
            mem.close()

    def test_search_kind_filter(self, tmp_path: Path) -> None:
        mem = EpisodicMemory(tmp_path / "ep.db")
        try:
            mem.add(kind="success_path", summary="hex seeds beat decimal",
                    detail="same numeric field as hex")
            mem.add(kind="harness_pitfall", summary="hex seeds beat decimal",
                    detail="unrelated")
            hits = mem.search("hex seeds", kind="success_path", top_k=5)
            assert hits and all(h.kind == "success_path" for h in hits)
        finally:
            mem.close()

    def test_clear(self, tmp_path: Path) -> None:
        mem = EpisodicMemory(tmp_path / "ep.db")
        try:
            mem.add(kind="success_path", summary="x", detail="y")
            mem.clear()
            assert mem.count() == 0
            assert mem.search("x") == []
        finally:
            mem.close()

    def test_invalid_kind_rejected(self, tmp_path: Path) -> None:
        mem = EpisodicMemory(tmp_path / "ep.db")
        try:
            try:
                mem.add(kind="nope", summary="x")
                raise AssertionError("expected EpisodicMemoryError")
            except EpisodicMemoryError:
                pass
        finally:
            mem.close()

    def test_empty_query_returns_nothing(self, tmp_path: Path) -> None:
        mem = EpisodicMemory(tmp_path / "ep.db")
        try:
            mem.add(kind="success_path", summary="x", detail="y")
            assert mem.search("   ") == []
        finally:
            mem.close()

    def test_kinds_enum(self) -> None:
        assert set(KINDS) == {
            "falsified_hypothesis", "harness_pitfall",
            "false_positive_pattern", "success_path",
        }
