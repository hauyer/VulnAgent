"""Semantic query engine tests."""

from __future__ import annotations

from vulnagent.analyzers.source.semantic_query import SemanticQuery, SemanticQueryEngine


class TestSemanticQuery:
    def test_execute_filters_by_api(self) -> None:
        engine = SemanticQueryEngine()
        q = SemanticQuery(from_clause="CallSite", where_clause='api = "strcpy"', select_clause="*")
        cg = {"parse": ("strcpy", "malloc"), "process": ("strcpy",)}
        result = engine.execute(q, cg)
        assert all("strcpy" in r for r in result.rows)
        assert len(result.rows) == 2

    def test_no_filter_returns_all(self) -> None:
        engine = SemanticQueryEngine()
        q = SemanticQuery(from_clause="CallSite", where_clause="", select_clause="*")
        cg = {"parse": ("strcpy",)}
        result = engine.execute(q, cg)
        assert len(result.rows) == 1
