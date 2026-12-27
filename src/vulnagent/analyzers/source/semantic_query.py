"""CodeQL-style semantic query engine.

Declarative queries over the program model.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["SemanticQuery", "QueryResult", "SemanticQueryEngine"]


@dataclass(frozen=True, slots=True)
class SemanticQuery:
    from_clause: str
    where_clause: str
    select_clause: str


@dataclass(frozen=True, slots=True)
class QueryResult:
    rows: tuple[str, ...]
    query: SemanticQuery


class SemanticQueryEngine:
    """Execute declarative queries over a call graph."""

    def execute(self, query: SemanticQuery, call_graph: dict[str, tuple[str, ...]]) -> QueryResult:
        """Execute a query. Supported: CallSite where api = X."""
        # Parse the where clause for simple equality
        api_filter = self._parse_where(query.where_clause)
        rows: list[str] = []
        for caller, callees in call_graph.items():
            for callee in callees:
                if api_filter is None or callee == api_filter:
                    rows.append(f"{caller} -> {callee}")
        return QueryResult(rows=tuple(rows), query=query)

    def _parse_where(self, where: str) -> str | None:
        """Extract api name from where clause like 'api = "strcpy"'."""
        if "=" in where:
            parts = where.split("=")
            if len(parts) >= 2:
                value = parts[-1].strip().strip('"').strip("'")
                return value
        return None
