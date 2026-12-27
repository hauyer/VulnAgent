"""Bidirectional call/import graph indexes, entry ranking, and packet emission."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
import re
from typing import Any, Sequence

from vulnagent.research.business_logic.models import (
    BusinessLogicPacket,
    SourceFileCache,
    _ENTRY_NAME_RE,
    _GUARD_SIGNAL_RE,
    _HANDLER_FILE_RE,
    _guess_cwe,
)
from vulnagent.research.business_logic.scoring import (
    LiteralScoreIndex,
    check_slice_taint,
)
from vulnagent.research.program_graph import MultiLangProgramGraph, SymbolNode


@dataclass(slots=True)
class SliceGraphIndex:
    """Bidirectional call edges, 1/2-hop module imports, and route/API metadata."""

    rev_edges: dict[str, list[tuple[str, int]]]
    fwd_edges: dict[str, list[tuple[str, int]]]
    rev_file_imports: dict[str, list[str]]
    fwd_file_imports: dict[str, list[str]]
    rev_file_imports_2hop: dict[str, list[str]]
    callables_by_file: dict[str, list[SymbolNode]]
    route_handler_ids: set[str]
    route_by_handler_id: dict[str, list[Any]]
    routes_by_file: dict[str, list[Any]]
    public_api_ids: set[str]
    cwe_guess: str


def build_slice_graph_index(
    graph: MultiLangProgramGraph,
    file_cache: SourceFileCache,
    indexed_files: Sequence[str],
    all_callables: Sequence[SymbolNode],
    file_query_score: dict[str, float],
    query_text: str,
) -> SliceGraphIndex:
    """Build bidirectional call and relevance-ranked module-import indexes."""
    rev_edges: dict[str, list[tuple[str, int]]] = {}
    fwd_edges: dict[str, list[tuple[str, int]]] = {}
    for u, v, attrs in graph.graph.edges(data=True):
        if not attrs.get("resolved"):
            continue
        su, sv = str(u), str(v)
        if su == sv or sv.startswith("external:"):
            continue
        ln_e = int(attrs.get("line", 0) or 0)
        rev_edges.setdefault(sv, []).append((su, ln_e))
        fwd_edges.setdefault(su, []).append((sv, ln_e))
    for vals in rev_edges.values():
        vals.sort()
    for vals in fwd_edges.values():
        vals.sort()

    rev_file_imports: dict[str, list[str]] = {}
    fwd_file_imports: dict[str, list[str]] = {}
    imports_map = getattr(graph, "_imports", {}) or {}
    resolve_mod = getattr(graph, "_resolve_module_file", None)
    resolve_go_pkg = getattr(graph, "_resolve_go_package_files", None)

    def _imp_rank_key(caller_f: str) -> tuple[float, int, str]:
        return (
            -file_query_score.get(caller_f, 0.0),
            0 if _HANDLER_FILE_RE.search(caller_f) else 1,
            caller_f,
        )

    if callable(resolve_mod) and imports_map:
        for caller_file, bindings in imports_map.items():
            seen_targets: set[str] = set()
            is_go = caller_file.endswith(".go")
            for b in bindings:
                mod = getattr(b, "module", "") or ""
                if not mod:
                    continue
                if is_go and callable(resolve_go_pkg):
                    targets = list(resolve_go_pkg(mod))[:12]
                else:
                    tf = resolve_mod(caller_file, mod)
                    targets = [tf] if tf else []
                for target_file in targets:
                    if target_file and target_file != caller_file and target_file not in seen_targets:
                        seen_targets.add(target_file)
                        rev_file_imports.setdefault(target_file, []).append(caller_file)
                        fwd_file_imports.setdefault(caller_file, []).append(target_file)
        reexport_re = re.compile(
            r"""(?:export\s+(?:\*|\{[^}]+\})\s+from\s+['"]([^'"]+)['"]|from\s+(\.[A-Za-z0-9_.]*)\s+import\s+)"""
        )
        for barrel_file in indexed_files:
            btext, _blines, _bsha = file_cache.load_file(barrel_file)
            if not btext or ("from " not in btext and "export " not in btext):
                continue
            for rm in reexport_re.finditer(btext[:32000]):
                mod = rm.group(1) or rm.group(2) or ""
                if not mod:
                    continue
                target_file = resolve_mod(barrel_file, mod)
                if target_file and target_file != barrel_file:
                    cur = rev_file_imports.setdefault(target_file, [])
                    if barrel_file not in cur:
                        cur.append(barrel_file)
                    fcur = fwd_file_imports.setdefault(barrel_file, [])
                    if target_file not in fcur:
                        fcur.append(target_file)
        for vals in rev_file_imports.values():
            vals.sort(key=_imp_rank_key)
        for vals in fwd_file_imports.values():
            vals.sort(key=_imp_rank_key)
        rev_file_imports_2hop: dict[str, list[str]] = {}
        for sink_f, direct_callers in rev_file_imports.items():
            hop2: list[str] = []
            seen2: set[str] = {sink_f, *direct_callers}
            for mid_f in direct_callers[:24]:
                for outer_f in rev_file_imports.get(mid_f, ())[:16]:
                    if outer_f not in seen2:
                        seen2.add(outer_f)
                        hop2.append(outer_f)
            if hop2:
                hop2.sort(key=_imp_rank_key)
                rev_file_imports_2hop[sink_f] = hop2
    else:
        rev_file_imports_2hop = {}

    callables_by_file: dict[str, list[SymbolNode]] = {}
    for sym in all_callables:
        callables_by_file.setdefault(sym.file, []).append(sym)
    for vals in callables_by_file.values():
        vals.sort(key=lambda s: (s.start_line, s.id))

    route_handler_ids = {r.handler_id for r in graph.routes if r.handler_id}
    route_by_handler_id: dict[str, list[Any]] = {}
    routes_by_file: dict[str, list[Any]] = {}
    for rspec in graph.routes:
        if rspec.handler_id:
            route_by_handler_id.setdefault(rspec.handler_id, []).append(rspec)
        if rspec.file:
            routes_by_file.setdefault(rspec.file, []).append(rspec)
    public_api_ids = {a.node_id for a in graph.public_apis if a.node_id}

    return SliceGraphIndex(
        rev_edges=rev_edges,
        fwd_edges=fwd_edges,
        rev_file_imports=rev_file_imports,
        fwd_file_imports=fwd_file_imports,
        rev_file_imports_2hop=rev_file_imports_2hop,
        callables_by_file=callables_by_file,
        route_handler_ids=route_handler_ids,
        route_by_handler_id=route_by_handler_id,
        routes_by_file=routes_by_file,
        public_api_ids=public_api_ids,
        cwe_guess=_guess_cwe(query_text),
    )


def entry_rank_bonus(
    node: SymbolNode,
    hops: int,
    index: SliceGraphIndex,
    lit_index: LiteralScoreIndex,
) -> tuple[float, str]:
    """Score how strong ``node`` is as an external/subsystem entry point."""
    bonus = 0.0
    ekind = "caller"
    if node.id in index.route_handler_ids or node.kind == "route":
        bonus += 6.5
        ekind = "route"
    elif node.id in index.public_api_ids or node.exported:
        bonus += 4.2
        ekind = "public_api"
    if _ENTRY_NAME_RE.match(node.name):
        bonus += 2.5
    if _HANDLER_FILE_RE.search(node.file):
        bonus += 2.0
    is_root_ep = not index.rev_edges.get(node.id)
    if is_root_ep:
        bonus += 4.0 if (
            node.id in index.route_handler_ids
            or node.id in index.public_api_ids
            or node.exported
            or not node.name.startswith("_")
        ) else 1.5
    file_stem = Path(node.file).stem.lower()
    if len(file_stem) >= 5 and node.name.lower() == file_stem:
        bonus += 4.5
    nlow = f"{node.file} {node.qualname} {node.signature}".lower()
    exact_ep_bonus = 0.0
    for low, weight, kind in lit_index.lit_weights[:16]:
        if low in nlow:
            bonus += min(4.5, weight * 0.48)
            if (
                kind in {"dotted", "route_path", "compound"}
                and len(low) >= 5
                and (low in node.name.lower() or low in node.signature.lower())
            ):
                exact_ep_bonus = max(exact_ep_bonus, 11.0)
    bonus += exact_ep_bonus
    f_q = lit_index.file_query_score.get(node.file, 0.0)
    if f_q > 0:
        bonus += min(6.0, f_q * 0.18)
    bonus += max(0.0, 2.0 - 0.45 * hops)
    return bonus, ekind


def best_route_in_file(
    route_file: str,
    co_sym: SymbolNode,
    index: SliceGraphIndex,
    lit_index: LiteralScoreIndex,
) -> Any | None:
    """Pick the highest-affinity route registration inside ``route_file``."""
    rlist = index.routes_by_file.get(route_file) or []
    if not rlist:
        return None
    co_low = co_sym.name.lower()
    best_r = None
    best_sc = -1.0
    for rspec in rlist:
        rtxt = f"{rspec.method} {rspec.path} {rspec.handler}".lower()
        sc = 0.0
        if len(co_low) >= 4 and co_low in rtxt:
            sc += 15.0
        for low, w, _k in lit_index.lit_weights[:14]:
            if low in rtxt:
                sc += min(8.0, w * 0.65)
        if sc > best_sc:
            best_sc = sc
            best_r = rspec
    return best_r if best_sc > 0 else rlist[0]


class PacketEmitter:
    """Deduplicating packet accumulator shared by backward, forward, and bridge stages."""

    def __init__(
        self,
        graph: MultiLangProgramGraph,
        file_cache: SourceFileCache,
        cwe_guess: str,
    ) -> None:
        self.graph = graph
        self.file_cache = file_cache
        self.cwe_guess = cwe_guess
        self.packets: list[BusinessLogicPacket] = []
        self.seen_pair_keys: set[tuple[str, int, str, int]] = set()
        self.route_promo_counts: dict[tuple[str, str], int] = {}
        self.route_only_sink_counts: dict[str, int] = {}

    def emit(
        self,
        *,
        entry_sym: SymbolNode,
        resolved_entry_line: int,
        co_sym: SymbolNode,
        crit_line: int,
        fwd_path: list[str],
        ekind: str,
        raw_score: float,
        matched_lits: Sequence[str],
        entry_file_override: str = "",
        entry_node_override: str = "",
        entry_label_override: str = "",
    ) -> bool:
        ef = entry_file_override or entry_sym.file
        pair_key = (ef, resolved_entry_line, co_sym.file, crit_line)
        if pair_key in self.seen_pair_keys:
            return False
        self.seen_pair_keys.add(pair_key)

        path_nodes = [
            n for nid in fwd_path if (n := self.graph.get_symbol(nid)) is not None
        ]
        taint_proven, tainted_vars = check_slice_taint(
            self.file_cache, entry_sym, co_sym, crit_line, path_nodes
        )
        final_score = raw_score + (2.5 if taint_proven else -1.0)

        snippets: list[dict[str, Any]] = []
        guards: list[dict[str, Any]] = []
        for pnode in path_nodes[:4]:
            sn = self.file_cache.snippet(
                pnode.file, pnode.start_line, min(pnode.end_line, pnode.start_line + 45)
            )
            if sn is not None:
                snippets.append(sn)
                for gm in _GUARD_SIGNAL_RE.finditer(sn["text"]):
                    guards.append({
                        "kind": "business_logic",
                        "pattern": gm.group(0),
                        "file": pnode.file,
                        "line": pnode.start_line + sn["text"].count("\n", 0, gm.start()),
                        "source_sha256": sn["sha256"],
                    })
                    if len(guards) >= 6:
                        break
        edges_out: list[dict[str, Any]] = []
        for left, right in zip(fwd_path, fwd_path[1:]):
            attrs = self.graph.graph.get_edge_data(left, right) or {}
            edges_out.append({
                "caller": left,
                "callee": right,
                "line": int(attrs.get("line", 0) or 0),
                "resolved": bool(attrs.get("resolved", False)),
            })
        enode = entry_node_override or entry_sym.id
        elabel = entry_label_override or f"{entry_sym.qualname} ({ef}:{resolved_entry_line})"
        seed_str = f"bl|{enode}|{resolved_entry_line}|{co_sym.id}|{crit_line}|{'->'.join(fwd_path)}"
        pid = "logic-" + hashlib.sha256(seed_str.encode("utf-8")).hexdigest()[:16]
        self.packets.append(BusinessLogicPacket(
            packet_id=pid,
            entry_kind=ekind,
            entry_label=elabel,
            entry_node=enode,
            entry_file=ef,
            entry_line=resolved_entry_line,
            sink_kind="business_logic",
            sink_symbol=co_sym.qualname,
            sink_file=co_sym.file,
            sink_line=crit_line,
            call_path=tuple(fwd_path),
            hop_count=max(0, len(fwd_path) - 1),
            cwe_guess=self.cwe_guess,
            taint_proven=taint_proven,
            tainted_vars=tainted_vars,
            matched_literals=tuple(matched_lits),
            guards=tuple(guards),
            unguarded=not guards,
            score=round(final_score, 4),
            snippets=tuple(snippets),
            edges=tuple(edges_out),
        ))
        return True
