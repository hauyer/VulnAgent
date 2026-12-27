"""Reverse inter-procedural business-logic & authorization slice analyzer (0 LLM tokens).

Classic injection slicers (``exec``/``sql``/``open``/``fetch``) miss the majority
of modern server/agent vulnerabilities — authorization bypasses, privilege/scope
escalations, allowlist/policy fail-open bugs, trust-boundary violations, and
handler dispatch flaws.

``BusinessLogicSliceAnalyzer`` orchestrates four acyclic stages under
``vulnagent.research.business_logic`` purely on :class:`MultiLangProgramGraph`
and public advisory prose (never reads ground-truth labels or answers):

1. ``scoring``: IDF-weighted literal indexing, critical-line pinpointing, and
   two-pass candidate critical-operation selection.
2. ``graph_index``: bidirectional call/module-import/route index construction
   and deduplicating packet emission.
3. ``slicing``: backward inter-procedural slicing from critical operations and
   forward 1..2-hop slicing from top entrypoints.
4. ``bridging``: Meet-in-the-Middle call/import/CHA/DI/same-package/PDG bridges
   and deterministic diversity-capped packet ranking.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Sequence

from vulnagent.research.business_logic.bridging import (
    collect_mitm_and_structural_bridges,
)
from vulnagent.research.business_logic.ranking import (
    rank_and_diversify_packets,
)
from vulnagent.research.business_logic.graph_index import (
    PacketEmitter,
    build_slice_graph_index,
)
from vulnagent.research.business_logic.models import (
    BusinessLogicPacket,
    BusinessLogicReport,
    SourceFileCache,
    _expand_identifier_variants,
    _extract_param_names,
    _guess_cwe,
    _same_subsystem_prefix,
)
from vulnagent.research.business_logic.scoring import (
    build_literal_index,
    check_slice_taint,
    pinpoint_critical_lines,
    score_critical_operations,
)
from vulnagent.research.business_logic.slicing import (
    collect_backward_slices,
    collect_forward_slices,
)
from vulnagent.research.program_graph import MultiLangProgramGraph, SymbolNode

__all__ = [
    "BusinessLogicPacket",
    "BusinessLogicReport",
    "BusinessLogicSliceAnalyzer",
    "analyze_business_logic",
]


class BusinessLogicSliceAnalyzer:
    """Reverse inter-procedural slicer for business-logic & authz vulnerabilities."""

    def __init__(
        self,
        graph: MultiLangProgramGraph,
        *,
        query_text: str = "",
        max_hops: int = 4,
    ) -> None:
        self.graph = graph
        self.root = Path(graph.root).resolve()
        self.query_text = str(query_text or getattr(graph, "query_text", "") or "")
        self.max_hops = max(1, min(int(max_hops), 6))
        self._source_cache = SourceFileCache(self.root)
        self._file_cache = self._source_cache._cache

    def _load_file(self, rel: str) -> tuple[str, list[str], str]:
        return self._source_cache.load_file(rel)

    def _snippet(self, rel: str, start_line: int, end_line: int) -> dict[str, Any] | None:
        return self._source_cache.snippet(rel, start_line, end_line)

    def _pinpoint_critical_lines(
        self,
        sym: SymbolNode,
        lines: list[str],
        lit_weights: Sequence[tuple[str, float, str]],
        *,
        max_points: int = 3,
    ) -> list[tuple[int, float, list[str]]]:
        return pinpoint_critical_lines(sym, lines, lit_weights, max_points=max_points)

    def _check_taint(
        self,
        entry_sym: SymbolNode,
        sink_sym: SymbolNode,
        sink_line: int,
        path_nodes: Sequence[SymbolNode],
    ) -> tuple[bool, tuple[str, ...]]:
        return check_slice_taint(self._source_cache, entry_sym, sink_sym, sink_line, path_nodes)

    def analyze(self, *, top_n: int | None = 20) -> BusinessLogicReport:
        indexed_files = list(self.graph.files_indexed)
        lit_index = build_literal_index(self._source_cache, indexed_files, self.query_text)
        if lit_index is None:
            return BusinessLogicReport(root=str(self.root))

        all_callables = [
            sym
            for sym in self.graph.symbols()
            if sym.kind in {"function", "method", "route"} and sym.file and sym.language != "external"
        ]
        co_sel = score_critical_operations(self._source_cache, all_callables, lit_index)
        if not co_sel.top_co:
            return BusinessLogicReport(root=str(self.root), symbols_scored=co_sel.symbols_scored)

        index = build_slice_graph_index(
            self.graph,
            self._source_cache,
            indexed_files,
            all_callables,
            lit_index.file_query_score,
            self.query_text,
        )
        emitter = PacketEmitter(self.graph, self._source_cache, index.cwe_guess)
        collect_backward_slices(
            self.graph, self._source_cache, lit_index, co_sel, index, emitter,
            max_hops=self.max_hops,
        )
        ep_pool_scored = collect_forward_slices(
            self.graph, self._source_cache, all_callables, lit_index, co_sel, index, emitter,
        )
        collect_mitm_and_structural_bridges(
            self.graph, self._source_cache, lit_index, co_sel, index, emitter, ep_pool_scored,
        )
        final_packets = rank_and_diversify_packets(emitter.packets, top_n=top_n)
        return BusinessLogicReport(
            root=str(self.root),
            packets=final_packets,
            symbols_scored=co_sel.symbols_scored,
            critical_candidates=len(co_sel.top_co),
        )


def analyze_business_logic(
    root: str | Path,
    *,
    graph: MultiLangProgramGraph | None = None,
    query_text: str = "",
    max_hops: int = 4,
    top_n: int | None = 28,
) -> BusinessLogicReport:
    """Convenience wrapper matching ``slice_repository`` and ``analyze_auth_matrix``."""
    from vulnagent.research.program_graph import build_program_graph

    resolved = (
        graph
        if graph is not None
        else build_program_graph(root, prioritize_core=True, query_text=query_text)
    )
    return BusinessLogicSliceAnalyzer(
        resolved, query_text=query_text, max_hops=max_hops
    ).analyze(top_n=top_n)
