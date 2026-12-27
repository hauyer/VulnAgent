"""Stage 3c: Meet-in-the-Middle, CHA, transitive DI, same-package, PDG bridges & ranking."""

from __future__ import annotations

from collections import deque
from dataclasses import replace
from pathlib import Path
import re
from typing import Any, Sequence

from vulnagent.research.business_logic.graph_index import (
    PacketEmitter,
    SliceGraphIndex,
    best_route_in_file,
)
from vulnagent.research.business_logic.models import (
    SourceFileCache,
    _COMMON_STDLIB_METHODS,
    _HANDLER_FILE_RE,
    _METHOD_CALL_RE,
    _same_subsystem_prefix,
)
from vulnagent.research.business_logic.ranking import (
    bridge_pdg_data_producers,
    preserve_same_package_security_callers,
    rank_and_diversify_packets,
)
from vulnagent.research.business_logic.scoring import (
    CriticalOpSelection,
    LiteralScoreIndex,
    pinpoint_critical_lines,
)
from vulnagent.research.program_graph import MultiLangProgramGraph, SymbolNode


def _is_barrel_file(rel_path: str) -> bool:
    return Path(rel_path).stem.lower() in {"index", "__init__", "mod"}


def _bfs_file_imp(
    fwd_file_imports: dict[str, list[str]], src_f: str, dst_f: str, max_h: int = 3
) -> int:
    q_f: deque[tuple[str, int, int]] = deque([(src_f, 0, 0)])
    best_cost: dict[str, int] = {src_f: 0}
    while q_f:
        cf, sem_h, raw_h = q_f.popleft()
        if sem_h > max_h or raw_h >= 4:
            continue
        for nf in fwd_file_imports.get(cf, ())[:28]:
            step_cost = 0 if (_is_barrel_file(nf) and nf != dst_f) else 1
            nxt_sem = sem_h + step_cost
            if nf == dst_f:
                return max(1, nxt_sem)
            if nxt_sem <= max_h and nxt_sem < best_cost.get(nf, 99) and len(best_cost) < 120:
                best_cost[nf] = nxt_sem
                if step_cost == 0:
                    q_f.appendleft((nf, nxt_sem, raw_h + 1))
                else:
                    q_f.append((nf, nxt_sem, raw_h + 1))
    return -1


def _bfs_sym_fwd(
    fwd_edges: dict[str, list[tuple[str, int]]],
    ep_ids: Sequence[str],
    co_id_set: set[str],
    max_h: int = 4,
) -> list[str] | None:
    q_s: deque[tuple[str, list[str]]] = deque([(eid, [eid]) for eid in ep_ids[:24]])
    seen_s: set[str] = set(ep_ids[:24])
    max_seen = 480 if max_h >= 5 else 360
    while q_s:
        cid, cpath = q_s.popleft()
        if len(cpath) - 1 >= max_h:
            continue
        for nid, _ln in fwd_edges.get(cid, ()):
            if nid in co_id_set:
                return [*cpath, nid]
            if nid not in seen_s and len(seen_s) < max_seen:
                seen_s.add(nid)
                q_s.append((nid, [*cpath, nid]))
    return None


def _preserve_monolithic_self_loops(
    top_bridge_files: Sequence[str],
    file_best_pkt_score: dict[str, float],
    existing_file_pairs: set[tuple[str, str]],
    file_cache: SourceFileCache,
    lit_index: LiteralScoreIndex,
    co_sel: CriticalOpSelection,
    index: SliceGraphIndex,
    emitter: PacketEmitter,
) -> None:
    best_self_score: dict[str, float] = {}
    for pkt in emitter.packets:
        if pkt.entry_file == pkt.sink_file and pkt.score > best_self_score.get(pkt.entry_file, 0.0):
            best_self_score[pkt.entry_file] = pkt.score
    for mono_f in top_bridge_files[:28]:
        if not _HANDLER_FILE_RE.search(mono_f):
            continue
        mono_best_sc = file_best_pkt_score.get(mono_f, 0.0)
        if mono_best_sc <= 0 or best_self_score.get(mono_f, 0.0) >= mono_best_sc * 0.88:
            continue
        mono_syms = [
            s for s in index.callables_by_file.get(mono_f, ())
            if max(0, int(s.end_line or s.start_line or 1) - int(s.start_line or 1)) >= 200
            and (s.id in index.route_handler_ids or s.kind == "route" or s.exported)
        ]
        if not mono_syms:
            continue
        mono_sym = max(
            mono_syms,
            key=lambda s: (
                1 if (s.kind == "route" or s.id in index.route_handler_ids) else 0,
                co_sel.sym_base_scores.get(s.id, 0.0),
                int(s.end_line or 0) - int(s.start_line or 0),
            ),
        )
        _mt, mlines, _msha = file_cache.load_file(mono_f)
        if not mlines:
            continue
        cached_m = co_sel.sym_best_crit.get(mono_sym.id)
        if cached_m is not None:
            m_cln, _m_lsc, m_lits = cached_m
        else:
            m_pts = pinpoint_critical_lines(mono_sym, mlines, lit_index.lit_weights, max_points=2)
            m_cln, _m_lsc, m_lits = m_pts[0] if m_pts else (int(mono_sym.start_line or 1), 0.0, [])
        target_sc = round(max(0.0, mono_best_sc - 0.5), 4)
        emitted_mono = emitter.emit(
            entry_sym=mono_sym,
            resolved_entry_line=int(mono_sym.start_line or 1),
            co_sym=mono_sym,
            crit_line=m_cln,
            fwd_path=[mono_sym.id],
            ekind="route" if (mono_sym.id in index.route_handler_ids or mono_sym.kind == "route") else "public_api",
            raw_score=target_sc,
            matched_lits=list(dict.fromkeys([*m_lits, *co_sel.sym_matched_lits.get(mono_sym.id, ())]))[:8],
        )
        if emitted_mono:
            existing_file_pairs.add((mono_f, mono_f))
        else:
            best_idx = -1
            best_ex_sc = -1.0
            for pi, epkt in enumerate(emitter.packets):
                if epkt.entry_file == mono_f and epkt.sink_file == mono_f and epkt.score > best_ex_sc:
                    best_ex_sc = epkt.score
                    best_idx = pi
            if best_idx >= 0 and emitter.packets[best_idx].score < target_sc:
                emitter.packets[best_idx] = replace(emitter.packets[best_idx], score=target_sc)


def _bridge_mitm_cha_and_imports(
    top_bridge_files: Sequence[str],
    file_best_pkt_score: dict[str, float],
    file_best_ep_sym: dict[str, tuple[float, SymbolNode]],
    file_best_co_sym: dict[str, tuple[float, SymbolNode, int, list[str]]],
    existing_file_pairs: set[tuple[str, str]],
    graph: MultiLangProgramGraph,
    file_cache: SourceFileCache,
    lit_index: LiteralScoreIndex,
    co_sel: CriticalOpSelection,
    index: SliceGraphIndex,
    emitter: PacketEmitter,
) -> list[tuple[str, str, SymbolNode, int, float]]:
    top_sink_bridge_set = set(top_bridge_files[:6])
    bridge_cands: list[tuple[int, float, str, str, SymbolNode | None, int, SymbolNode, int, list[str], str, Any | None]] = []

    for ep_f in top_bridge_files[:28]:
        ep_has_routes_only = (not index.callables_by_file.get(ep_f)) and bool(index.routes_by_file.get(ep_f))
        ep_entry = file_best_ep_sym.get(ep_f)
        if ep_entry is None and not ep_has_routes_only:
            continue
        ep_low = ep_f.lower()
        ep_is_surface = bool(_HANDLER_FILE_RE.search(ep_f) or "/cli/" in ep_low)
        ep_surface_bonus = (
            4.0
            if any(seg in ep_low for seg in ("/cli/", "/routes/", "/controllers/", "/handlers/", "/gateway/", "/server/"))
            else 0.0
        )
        ep_ids_in_f = [
            s.id for s in sorted(
                index.callables_by_file.get(ep_f, ()),
                key=lambda sym: (-co_sel.sym_base_scores.get(sym.id, 0.0), sym.start_line),
            )[:24]
        ]
        ep_text_f, ep_lines_f, _ = file_cache.load_file(ep_f)
        ep_called_methods: set[str] = set()
        if ep_text_f and _HANDLER_FILE_RE.search(ep_f):
            ep_called_methods = {
                m.group(1) for m in _METHOD_CALL_RE.finditer(ep_text_f[:40000])
                if m.group(1) not in _COMMON_STDLIB_METHODS
            }
        for co_f in top_bridge_files[:20]:
            if ep_f == co_f or (ep_f, co_f) in existing_file_pairs:
                continue
            co_entry = file_best_co_sym.get(co_f)
            if co_entry is None:
                continue
            co_comb_sc, co_sym_b, co_ln_b, _co_lits_b = co_entry
            co_syms_f = index.callables_by_file.get(co_f, ())
            co_id_set = {s.id for s in co_syms_f}

            sym_max_h = 5 if (ep_is_surface and co_f in top_sink_bridge_set) else 4
            sym_path = _bfs_sym_fwd(index.fwd_edges, ep_ids_in_f, co_id_set, max_h=sym_max_h) if ep_ids_in_f and co_id_set else None
            if sym_path is not None:
                ep_node = graph.get_symbol(sym_path[0])
                co_node = graph.get_symbol(sym_path[-1]) or co_sym_b
                if ep_node is not None:
                    c_pt = co_sel.sym_best_crit.get(co_node.id)
                    use_cln = c_pt[0] if c_pt is not None else co_ln_b
                    sc_b = (
                        0.50 * file_best_pkt_score.get(ep_f, lit_index.file_query_score.get(ep_f, 0.0))
                        + 0.50 * max(file_best_pkt_score.get(co_f, 0.0), co_comb_sc)
                        + 12.0 + ep_surface_bonus - 0.6 * (len(sym_path) - 1)
                    )
                    bridge_cands.append((0, sc_b, ep_f, co_f, ep_node, int(ep_node.start_line or 1), co_node, use_cln, sym_path, "mitm_call", None))
                    continue

            if ep_called_methods and ep_entry is not None and _same_subsystem_prefix(ep_f, co_f):
                matched_co: SymbolNode | None = None
                if co_sym_b.name in ep_called_methods:
                    matched_co = co_sym_b
                else:
                    for cs_cand in sorted(
                        co_syms_f,
                        key=lambda s: (-co_sel.sym_base_scores.get(s.id, 0.0), s.start_line),
                    ):
                        if cs_cand.name in ep_called_methods:
                            matched_co = cs_cand
                            break
                if matched_co is not None:
                    caller_ep = ep_entry[1]
                    call_re_m = re.compile(rf"\.{re.escape(matched_co.name)}\s*\(")
                    for es_cand in index.callables_by_file.get(ep_f, ()):
                        es0 = max(1, int(es_cand.start_line or 1))
                        ee0 = min(len(ep_lines_f), max(es0, int(es_cand.end_line or es0)))
                        if call_re_m.search("\n".join(ep_lines_f[es0 - 1 : ee0])):
                            caller_ep = es_cand
                            break
                    c_pt = co_sel.sym_best_crit.get(matched_co.id)
                    use_cln = c_pt[0] if c_pt is not None else co_ln_b
                    sc_b = (
                        0.50 * file_best_pkt_score.get(ep_f, lit_index.file_query_score.get(ep_f, 0.0))
                        + 0.50 * max(file_best_pkt_score.get(co_f, 0.0), co_comb_sc)
                        + 11.0
                    )
                    bridge_cands.append((0, sc_b, ep_f, co_f, caller_ep, int(caller_ep.start_line or 1), matched_co, use_cln, [caller_ep.id, matched_co.id], "cha_dispatch", None))
                    continue

            imp_h = _bfs_file_imp(index.fwd_file_imports, ep_f, co_f, max_h=3)
            if imp_h > 0:
                if ep_has_routes_only:
                    br = best_route_in_file(ep_f, co_sym_b, index, lit_index)
                    if br is not None:
                        rtxt_b = f"{br.path} {br.handler}".lower()
                        rmatch_b = (
                            (len(co_sym_b.name) >= 4 and co_sym_b.name.lower() in rtxt_b)
                            or any(low in rtxt_b for low, _w, _k in lit_index.lit_weights[:10])
                        )
                        if imp_h >= 2 and not rmatch_b:
                            continue
                        sc_b = (
                            max(file_best_pkt_score.get(co_f, 0.0), co_comb_sc)
                            - 1.5 - 0.5 * imp_h + (3.0 if rmatch_b else 0.0)
                        )
                        bridge_cands.append((1, sc_b, ep_f, co_f, None, int(br.line or 1), co_sym_b, co_ln_b, [co_sym_b.id], "route", br))
                        continue
                elif ep_entry is not None and (
                    imp_h <= 2 or (imp_h == 3 and ep_is_surface and co_f in top_sink_bridge_set)
                ):
                    ep_node = ep_entry[1]
                    sc_b = (
                        0.46 * file_best_pkt_score.get(ep_f, lit_index.file_query_score.get(ep_f, 0.0))
                        + 0.50 * max(file_best_pkt_score.get(co_f, 0.0), co_comb_sc)
                        + 2.0 + ep_surface_bonus - 0.7 * imp_h
                    )
                    bridge_cands.append((1, sc_b, ep_f, co_f, ep_node, int(ep_node.start_line or 1), co_sym_b, co_ln_b, [ep_node.id, co_sym_b.id], "mitm_import", None))
                    continue

    bridge_cands.sort(key=lambda item: (item[0], -item[1], item[2], item[3]))
    bridge_emitted = 0
    mitm_import_emitted = 0
    emitted_mitm_call_edges: list[tuple[str, str, SymbolNode, int, float]] = []
    for _pri, sc_b, ep_f, co_f, ep_node, ep_ln, co_node, co_ln, bpath, bkind, br_spec in bridge_cands:
        if (ep_f, co_f) in existing_file_pairs:
            continue
        if bkind == "mitm_import" and mitm_import_emitted >= 4:
            continue
        if br_spec is not None and emitter.route_only_sink_counts.get(co_f, 0) >= 2:
            continue
        b_lits = list(dict.fromkeys([
            *co_sel.sym_matched_lits.get(co_node.id, ()),
            *(co_sel.sym_matched_lits.get(ep_node.id, ()) if ep_node is not None else ()),
        ]))[:8]
        if br_spec is not None:
            ok = emitter.emit(
                entry_sym=co_node,
                resolved_entry_line=ep_ln,
                co_sym=co_node,
                crit_line=co_ln,
                fwd_path=bpath,
                ekind="route",
                raw_score=sc_b,
                matched_lits=b_lits,
                entry_file_override=br_spec.file,
                entry_node_override=f"{br_spec.file}:{br_spec.method} {br_spec.path}@{br_spec.line}",
                entry_label_override=f"{br_spec.method} {br_spec.path} ({br_spec.file}:{br_spec.line})",
            )
            if ok:
                emitter.route_only_sink_counts[co_f] = emitter.route_only_sink_counts.get(co_f, 0) + 1
        elif ep_node is not None:
            ok = emitter.emit(
                entry_sym=ep_node,
                resolved_entry_line=ep_ln,
                co_sym=co_node,
                crit_line=co_ln,
                fwd_path=bpath,
                ekind=bkind,
                raw_score=sc_b,
                matched_lits=b_lits,
            )
        else:
            ok = False
        if ok:
            existing_file_pairs.add((ep_f, co_f))
            if bkind == "mitm_call" and ep_node is not None:
                emitted_mitm_call_edges.append((ep_f, co_f, ep_node, ep_ln, sc_b))
            if bkind == "mitm_import":
                mitm_import_emitted += 1
            bridge_emitted += 1
            if bridge_emitted >= 8:
                break
    return emitted_mitm_call_edges


def _bridge_transitive_di_layers(
    emitted_mitm_call_edges: Sequence[tuple[str, str, SymbolNode, int, float]],
    top_bridge_files: Sequence[str],
    file_best_pkt_score: dict[str, float],
    file_best_co_sym: dict[str, tuple[float, SymbolNode, int, list[str]]],
    existing_file_pairs: set[tuple[str, str]],
    lit_index: LiteralScoreIndex,
    co_sel: CriticalOpSelection,
    index: SliceGraphIndex,
    emitter: PacketEmitter,
) -> None:
    transitive_emitted = 0
    for ep_f, mid_f, ep_node, ep_ln, sc_ab in emitted_mitm_call_edges:
        if transitive_emitted >= 3:
            break
        ep_low_t = ep_f.lower()
        if not (
            _HANDLER_FILE_RE.search(ep_f)
            or any(seg in ep_low_t for seg in ("/cli/", "/handler/", "/controller/", "/routes/"))
        ):
            continue
        for co_f in top_bridge_files[:5]:
            if co_f in {ep_f, mid_f} or (ep_f, co_f) in existing_file_pairs:
                continue
            co_entry_t = file_best_co_sym.get(co_f)
            if co_entry_t is None:
                continue
            if _bfs_file_imp(index.fwd_file_imports, mid_f, co_f, max_h=2) <= 0:
                continue
            co_comb_t, co_sym_t, co_ln_t, _co_lits_t = co_entry_t
            sc_t = max(
                0.46 * max(file_best_pkt_score.get(ep_f, 0.0), lit_index.file_query_score.get(ep_f, 0.0), sc_ab)
                + 0.50 * max(file_best_pkt_score.get(co_f, 0.0), co_comb_t)
                + 4.0,
                max(file_best_pkt_score.get(co_f, 0.0), co_comb_t) - 1.5,
            )
            t_lits = list(dict.fromkeys([
                *co_sel.sym_matched_lits.get(co_sym_t.id, ()),
                *co_sel.sym_matched_lits.get(ep_node.id, ()),
            ]))[:8]
            if emitter.emit(
                entry_sym=ep_node,
                resolved_entry_line=ep_ln,
                co_sym=co_sym_t,
                crit_line=co_ln_t,
                fwd_path=[ep_node.id, co_sym_t.id],
                ekind="mitm_transitive",
                raw_score=sc_t,
                matched_lits=t_lits,
            ):
                existing_file_pairs.add((ep_f, co_f))
                transitive_emitted += 1
                break


def collect_mitm_and_structural_bridges(
    graph: MultiLangProgramGraph,
    file_cache: SourceFileCache,
    lit_index: LiteralScoreIndex,
    co_sel: CriticalOpSelection,
    index: SliceGraphIndex,
    emitter: PacketEmitter,
    ep_pool_scored: Sequence[tuple[float, SymbolNode]],
) -> None:
    """Stage 3c: orchestrate self-loop, MITM/CHA/import, DI, same-package, and PDG bridges."""
    file_best_pkt_score: dict[str, float] = {}
    file_best_ep_sym: dict[str, tuple[float, SymbolNode]] = {}
    file_best_co_sym: dict[str, tuple[float, SymbolNode, int, list[str]]] = {}
    existing_file_pairs: set[tuple[str, str]] = set()
    for pkt in emitter.packets:
        existing_file_pairs.add((pkt.entry_file, pkt.sink_file))
        if pkt.score > file_best_pkt_score.get(pkt.entry_file, -1.0):
            file_best_pkt_score[pkt.entry_file] = pkt.score
        if pkt.score > file_best_pkt_score.get(pkt.sink_file, -1.0):
            file_best_pkt_score[pkt.sink_file] = pkt.score
        enode = graph.get_symbol(pkt.entry_node)
        if enode is not None and pkt.score > file_best_ep_sym.get(enode.file, (-1.0, enode))[0]:
            file_best_ep_sym[enode.file] = (pkt.score, enode)
    for comb_sc, csym, cln, mlits in co_sel.top_co:
        if comb_sc > file_best_co_sym.get(csym.file, (-1.0, csym, cln, mlits))[0]:
            file_best_co_sym[csym.file] = (comb_sc, csym, cln, mlits)
    for ep_sc, esym in ep_pool_scored[:60]:
        if ep_sc > file_best_ep_sym.get(esym.file, (-1.0, esym))[0]:
            file_best_ep_sym[esym.file] = (ep_sc, esym)

    active_file_rank: list[tuple[float, str]] = []
    cand_file_set = set(file_best_pkt_score) | set(file_best_co_sym) | {
        rf for rf in index.routes_by_file if lit_index.file_query_score.get(rf, 0.0) > 0
    }
    for rel_f in cand_file_set:
        fsc = max(file_best_pkt_score.get(rel_f, 0.0), lit_index.file_query_score.get(rel_f, 0.0) * 1.35)
        if fsc > 0:
            active_file_rank.append((fsc, rel_f))
    active_file_rank.sort(key=lambda item: (-item[0], item[1]))
    top_bridge_files = [rf for _sc, rf in active_file_rank[:28]]

    _preserve_monolithic_self_loops(
        top_bridge_files, file_best_pkt_score, existing_file_pairs,
        file_cache, lit_index, co_sel, index, emitter,
    )
    emitted_mitm_call_edges = _bridge_mitm_cha_and_imports(
        top_bridge_files, file_best_pkt_score, file_best_ep_sym, file_best_co_sym,
        existing_file_pairs, graph, file_cache, lit_index, co_sel, index, emitter,
    )
    _bridge_transitive_di_layers(
        emitted_mitm_call_edges, top_bridge_files, file_best_pkt_score,
        file_best_co_sym, existing_file_pairs, lit_index, co_sel, index, emitter,
    )
    preserve_same_package_security_callers(
        top_bridge_files, file_best_pkt_score, file_best_co_sym,
        existing_file_pairs, graph, lit_index, co_sel, index, emitter,
    )
    bridge_pdg_data_producers(
        top_bridge_files, file_best_pkt_score, file_best_co_sym,
        existing_file_pairs, graph, lit_index, co_sel, index, emitter,
    )
