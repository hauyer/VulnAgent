"""Stage 3 & 3b: backward slicing from critical ops and forward slicing from top entries."""

from __future__ import annotations

from collections import deque
from pathlib import Path
import re
from typing import Sequence

from vulnagent.research.business_logic.graph_index import (
    PacketEmitter,
    SliceGraphIndex,
    best_route_in_file,
    entry_rank_bonus,
)
from vulnagent.research.business_logic.models import (
    SourceFileCache,
    _ENTRY_NAME_RE,
    _HANDLER_FILE_RE,
    _STRICT_SECURITY_OP_RE,
)
from vulnagent.research.business_logic.scoring import (
    CriticalOpSelection,
    LiteralScoreIndex,
    pinpoint_critical_lines,
)
from vulnagent.research.program_graph import MultiLangProgramGraph, SymbolNode


def _order_diverse_candidates(
    candidates: list[tuple[float, str, SymbolNode, list[str]]],
    co_file: str,
) -> list[tuple[float, str, SymbolNode, list[str]]]:
    """Preserve both cross-file entrypoints and strong same-file handlers."""
    ordered_cands: list[tuple[float, str, SymbolNode, list[str]]] = []
    if not candidates:
        return ordered_cands
    first = candidates[0]
    ordered_cands.append(first)
    first_is_cross = first[2].file != co_file
    diverse_second = next(
        (
            c for c in candidates[1:]
            if (c[2].file != co_file) != first_is_cross
            or c[2].file != first[2].file
        ),
        None,
    )
    if diverse_second is not None:
        ordered_cands.append(diverse_second)
    same_file_fallback = next(
        (
            c for c in candidates[1:]
            if c is not diverse_second
            and c[2].file == co_file
            and first_is_cross
            and (diverse_second is None or diverse_second[2].file != co_file)
        ),
        None,
    )
    if same_file_fallback is not None:
        ordered_cands.append(same_file_fallback)
    for c in candidates[1:]:
        if c is not diverse_second and c is not same_file_fallback:
            ordered_cands.append(c)
    return ordered_cands


def collect_backward_slices(
    graph: MultiLangProgramGraph,
    file_cache: SourceFileCache,
    lit_index: LiteralScoreIndex,
    co_sel: CriticalOpSelection,
    index: SliceGraphIndex,
    emitter: PacketEmitter,
    *,
    max_hops: int,
) -> None:
    """Stage 3 & 3a: reverse call/import slicing and cross-file route promotion."""
    for co_idx, (co_score, co_sym, crit_line, matched_lits) in enumerate(co_sel.top_co):
        candidates: list[tuple[float, str, SymbolNode, list[str]]] = []
        co_span = max(0, int(co_sym.end_line or co_sym.start_line or 1) - int(co_sym.start_line or 1))
        if (
            co_sym.id in index.route_handler_ids
            or co_sym.id in index.public_api_ids
            or co_sym.exported
            or co_sym.kind == "route"
            or _ENTRY_NAME_RE.match(co_sym.name)
            or (_HANDLER_FILE_RE.search(co_sym.file) and co_span >= 40)
        ):
            eb, ek = entry_rank_bonus(co_sym, 0, index, lit_index)
            candidates.append((co_score + eb, ek, co_sym, [co_sym.id]))

        inner_route: SymbolNode | None = None
        inner_span = 10**9
        for sf_sym in index.callables_by_file.get(co_sym.file, ()):
            if sf_sym.id == co_sym.id:
                continue
            sf_start = int(sf_sym.start_line or 0)
            sf_end = int(sf_sym.end_line or 0)
            if sf_sym.kind == "route" and sf_start <= crit_line <= sf_end:
                sp = sf_end - sf_start
                if sp < inner_span:
                    inner_span = sp
                    inner_route = sf_sym
            if sf_start <= int(co_sym.start_line or 0) <= sf_end and sf_sym.id not in {c[2].id for c in candidates}:
                eb, ek = entry_rank_bonus(sf_sym, 1, index, lit_index)
                candidates.append((co_score + eb + 1.5, ek, sf_sym, [sf_sym.id, co_sym.id]))
        if inner_route is not None and inner_route.id not in {c[2].id for c in candidates}:
            eb, ek = entry_rank_bonus(inner_route, 0, index, lit_index)
            candidates.append((co_score + eb + 5.5, ek, inner_route, [inner_route.id]))

        queue: deque[tuple[str, list[str]]] = deque([(co_sym.id, [co_sym.id])])
        visited: set[str] = {co_sym.id}
        while queue:
            curr, rev_path = queue.popleft()
            hops = len(rev_path) - 1
            if hops >= max_hops:
                continue
            for caller_id, _call_line in index.rev_edges.get(curr, ())[:24]:
                if caller_id in visited:
                    continue
                visited.add(caller_id)
                caller_sym = graph.get_symbol(caller_id)
                if caller_sym is None or caller_sym.kind == "external":
                    continue
                fwd_path = list(reversed([*rev_path, caller_id]))
                eb, ek = entry_rank_bonus(caller_sym, hops + 1, index, lit_index)
                cross_bonus = 3.0 if caller_sym.file != co_sym.file else 1.2
                if (
                    caller_sym.file != co_sym.file
                    and hops == 0
                    and Path(caller_sym.file).parent == Path(co_sym.file).parent
                ):
                    cross_bonus += 2.2
                candidates.append((co_score + eb + cross_bonus, ek, caller_sym, fwd_path))
                if hops + 1 < max_hops and len(visited) < 80:
                    queue.append((caller_id, [*rev_path, caller_id]))

        co_exported_names = {
            s.name for s in index.callables_by_file.get(co_sym.file, ())
            if s.exported and len(s.name) >= 4
        }
        if len(co_sym.name) >= 4:
            co_exported_names.add(co_sym.name)
        if co_sym.parent_name and len(co_sym.parent_name) >= 4:
            co_exported_names.add(co_sym.parent_name)
        imp_candidates = [
            *((f, 1) for f in index.rev_file_imports.get(co_sym.file, ())[:12]),
            *((f, 2) for f in index.rev_file_imports_2hop.get(co_sym.file, ())[:8]),
        ]
        seen_cand_ids = {c[2].id for c in candidates}
        imp_ref_lines: dict[str, int] = {}
        for imp_file, imp_hops in imp_candidates:
            imp_fscore = lit_index.file_query_score.get(imp_file, 0.0)
            if imp_hops == 2 and imp_fscore <= 0 and not _HANDLER_FILE_RE.search(imp_file):
                continue
            _imp_text, imp_lines, _ = file_cache.load_file(imp_file)
            if not imp_lines:
                continue
            best_imp: tuple[float, SymbolNode, int] | None = None
            for isym in index.callables_by_file.get(imp_file, ()):
                if isym.id in visited or isym.id in seen_cand_ids:
                    continue
                s0 = max(1, int(isym.start_line or 1))
                e0 = min(len(imp_lines), max(s0, int(isym.end_line or s0)))
                ibody = "\n".join(imp_lines[s0 - 1 : e0])
                direct_call = bool(
                    len(co_sym.name) >= 4
                    and re.search(rf"\b{re.escape(co_sym.name)}\s*\(", ibody)
                )
                direct_ref = direct_call or (co_sym.name in ibody if len(co_sym.name) >= 4 else False)
                any_ref = direct_ref or any(nm in ibody for nm in co_exported_names)
                route_bridge = (
                    imp_hops == 2
                    and (isym.id in index.route_handler_ids or isym.kind == "route" or isym.exported)
                    and imp_fscore >= 6.0
                )
                if not (any_ref or route_bridge):
                    continue
                ref_ln = 0
                if direct_call:
                    cm = re.search(rf"\b{re.escape(co_sym.name)}\s*\(", ibody)
                    if cm:
                        ref_ln = s0 + ibody.count("\n", 0, cm.start())
                elif direct_ref:
                    pos = ibody.find(co_sym.name)
                    if pos >= 0:
                        ref_ln = s0 + ibody.count("\n", 0, pos)
                elif any_ref:
                    for nm in sorted(co_exported_names):
                        pos = ibody.find(nm)
                        if pos >= 0:
                            ref_ln = s0 + ibody.count("\n", 0, pos)
                            break
                eb, _ek = entry_rank_bonus(isym, imp_hops, index, lit_index)
                isc = (
                    eb
                    + (2.8 if direct_call else (1.8 if direct_ref else (1.0 if any_ref else 0.4)))
                    - (0.5 if imp_hops == 2 else 0.0)
                )
                if best_imp is None or isc > best_imp[0]:
                    best_imp = (isc, isym, ref_ln)
            if best_imp is not None:
                isc, isym, ref_ln = best_imp
                seen_cand_ids.add(isym.id)
                if ref_ln > 0:
                    imp_ref_lines[isym.id] = ref_ln
                ek = "route" if (isym.id in index.route_handler_ids or isym.kind == "route") else "import_caller"
                candidates.append((co_score + isc + 0.5, ek, isym, [isym.id, co_sym.id]))
                up_q: deque[tuple[str, list[str]]] = deque([(isym.id, [isym.id])])
                up_seen: set[str] = {isym.id}
                while up_q:
                    ucur, upath = up_q.popleft()
                    if len(upath) >= 3:
                        continue
                    for up_id, _uln in index.rev_edges.get(ucur, ())[:12]:
                        if up_id in up_seen:
                            continue
                        up_seen.add(up_id)
                        up_sym = graph.get_symbol(up_id)
                        if up_sym is None or up_sym.file != imp_file:
                            continue
                        full_up = list(reversed([*upath, up_id])) + [co_sym.id]
                        if up_id not in seen_cand_ids and not up_sym.name.startswith("_"):
                            seen_cand_ids.add(up_id)
                            ueb, uek = entry_rank_bonus(up_sym, imp_hops + len(upath), index, lit_index)
                            candidates.append((co_score + ueb + 3.5, uek, up_sym, full_up))
                        up_q.append((up_id, [*upath, up_id]))
                imp_stem = Path(imp_file).stem.lower()
                if len(imp_stem) >= 5 and (isym.name.startswith("_") or index.rev_edges.get(isym.id)):
                    for m_sym in index.callables_by_file.get(imp_file, ()):
                        if m_sym.id not in seen_cand_ids and m_sym.name.lower() == imp_stem:
                            seen_cand_ids.add(m_sym.id)
                            meb, mek = entry_rank_bonus(m_sym, imp_hops, index, lit_index)
                            candidates.append((co_score + meb + 4.5, mek, m_sym, [m_sym.id, co_sym.id]))
                            break

        candidates.sort(key=lambda item: (-item[0], len(item[3]), item[2].file, item[2].start_line))
        ordered_cands = _order_diverse_candidates(candidates, co_sym.file)
        emit_limit = (
            3
            if (
                (co_span >= 80 and any(c[2].file == co_sym.file for c in ordered_cands))
                or (co_idx < 12 and any(c[2].file != co_sym.file for c in ordered_cands))
            )
            else 2
        )
        emitted_for_co = 0
        for raw_score, ekind, entry_sym, fwd_path in ordered_cands:
            resolved_entry_line = int(entry_sym.start_line or 1)
            span = max(0, int(entry_sym.end_line or resolved_entry_line) - resolved_entry_line)
            if len(fwd_path) >= 2:
                first_edge = graph.graph.get_edge_data(fwd_path[0], fwd_path[1]) or {}
                edge_ln = int(first_edge.get("line", 0) or 0) or int(imp_ref_lines.get(entry_sym.id, 0) or 0)
                if (
                    span >= 120
                    and edge_ln > resolved_entry_line
                    and edge_ln <= int(entry_sym.end_line or edge_ln)
                    and edge_ln - resolved_entry_line >= 30
                ):
                    resolved_entry_line = edge_ln
            elif span >= 200 and entry_sym.file == co_sym.file:
                route_lits = [low for low, _w, k in lit_index.lit_weights[:10] if k == "route_path"]
                if route_lits:
                    _et, elines_ep, _ = file_cache.load_file(entry_sym.file)
                    s_ep = max(1, resolved_entry_line)
                    e_ep = min(len(elines_ep), max(s_ep, min(crit_line, int(entry_sym.end_line or crit_line))))
                    for ln_ep in range(s_ep, e_ep + 1):
                        llow = elines_ep[ln_ep - 1].lower()
                        if any(rl in llow for rl in route_lits):
                            if ln_ep - resolved_entry_line >= 15:
                                resolved_entry_line = ln_ep
                            break

            if not emitter.emit(
                entry_sym=entry_sym,
                resolved_entry_line=resolved_entry_line,
                co_sym=co_sym,
                crit_line=crit_line,
                fwd_path=fwd_path,
                ekind=ekind,
                raw_score=raw_score,
                matched_lits=matched_lits,
            ):
                continue
            ext_routes = [
                r for r in index.route_by_handler_id.get(entry_sym.id, ())
                if r.file and r.file != entry_sym.file
            ]
            if ext_routes:
                best_r = max(
                    ext_routes,
                    key=lambda r: sum(
                        w for low, w, _k in lit_index.lit_weights[:12]
                        if low in f"{r.path} {r.handler}".lower()
                    ),
                )
                rpk = (best_r.file, co_sym.file)
                if emitter.route_promo_counts.get(rpk, 0) < 2:
                    if emitter.emit(
                        entry_sym=entry_sym,
                        resolved_entry_line=int(best_r.line or 1),
                        co_sym=co_sym,
                        crit_line=crit_line,
                        fwd_path=fwd_path,
                        ekind="route",
                        raw_score=raw_score + 2.5,
                        matched_lits=matched_lits,
                        entry_file_override=best_r.file,
                        entry_node_override=f"{best_r.file}:{best_r.method} {best_r.path}@{best_r.line}",
                        entry_label_override=f"{best_r.method} {best_r.path} ({best_r.file}:{best_r.line})",
                    ):
                        emitter.route_promo_counts[rpk] = emitter.route_promo_counts.get(rpk, 0) + 1
            emitted_for_co += 1
            if emitted_for_co >= emit_limit:
                break

        for imp_file, imp_hops in imp_candidates[:10]:
            if index.callables_by_file.get(imp_file) or not index.routes_by_file.get(imp_file):
                continue
            if emitter.route_only_sink_counts.get(co_sym.file, 0) >= 2:
                continue
            rpk = (imp_file, co_sym.file)
            if emitter.route_promo_counts.get(rpk, 0) >= 2:
                continue
            best_r = best_route_in_file(imp_file, co_sym, index, lit_index)
            if best_r is None:
                continue
            rtxt = f"{best_r.path} {best_r.handler}".lower()
            route_matches_query = (
                (len(co_sym.name) >= 4 and co_sym.name.lower() in rtxt)
                or any(low in rtxt for low, _w, _k in lit_index.lit_weights[:10])
            )
            if imp_hops >= 2 and not route_matches_query:
                continue
            if imp_hops == 1 and lit_index.file_query_score.get(imp_file, 0.0) <= 0 and not route_matches_query:
                continue
            if emitter.emit(
                entry_sym=co_sym,
                resolved_entry_line=int(best_r.line or 1),
                co_sym=co_sym,
                crit_line=crit_line,
                fwd_path=[co_sym.id],
                ekind="route",
                raw_score=co_score + 4.5 - 1.5 * imp_hops + (2.0 if route_matches_query else 0.0),
                matched_lits=matched_lits,
                entry_file_override=best_r.file,
                entry_node_override=f"{best_r.file}:{best_r.method} {best_r.path}@{best_r.line}",
                entry_label_override=f"{best_r.method} {best_r.path} ({best_r.file}:{best_r.line})",
            ):
                emitter.route_promo_counts[rpk] = emitter.route_promo_counts.get(rpk, 0) + 1
                emitter.route_only_sink_counts[co_sym.file] = emitter.route_only_sink_counts.get(co_sym.file, 0) + 1


def collect_forward_slices(
    graph: MultiLangProgramGraph,
    file_cache: SourceFileCache,
    all_callables: Sequence[SymbolNode],
    lit_index: LiteralScoreIndex,
    co_sel: CriticalOpSelection,
    index: SliceGraphIndex,
    emitter: PacketEmitter,
) -> list[tuple[float, SymbolNode]]:
    """Stage 3b: forward 1..2-hop slicing from top entrypoints and monolithic dispatchers."""
    ep_pool_scored: list[tuple[float, SymbolNode]] = []
    for sym in all_callables:
        if sym.file not in lit_index.active_files:
            continue
        if not (
            sym.id in index.route_handler_ids
            or sym.id in index.public_api_ids
            or sym.exported
            or sym.kind == "route"
            or _ENTRY_NAME_RE.match(sym.name)
            or _HANDLER_FILE_RE.search(sym.file)
        ):
            continue
        eb, _ek = entry_rank_bonus(sym, 0, index, lit_index)
        ep_sc = (
            co_sel.sym_base_scores.get(sym.id, 0.0)
            + eb
            + min(10.0, lit_index.file_query_score.get(sym.file, 0.0) * 0.25)
        )
        if ep_sc > 0:
            ep_pool_scored.append((ep_sc, sym))
    ep_pool_scored.sort(key=lambda item: (-item[0], item[1].file, item[1].start_line, item[1].id))

    top_ep_syms: list[tuple[float, SymbolNode]] = []
    ep_per_file: dict[str, int] = {}
    for ep_sc, esym in ep_pool_scored:
        if ep_per_file.get(esym.file, 0) >= 2:
            continue
        ep_per_file[esym.file] = ep_per_file.get(esym.file, 0) + 1
        top_ep_syms.append((ep_sc, esym))
        if len(top_ep_syms) >= 24:
            break

    existing_ep_ids = {esym.id for _sc, esym in top_ep_syms}
    stage3_handler_scores: dict[str, float] = {}
    for pkt in emitter.packets:
        if _HANDLER_FILE_RE.search(pkt.entry_file) and pkt.score > stage3_handler_scores.get(pkt.entry_file, 0.0):
            stage3_handler_scores[pkt.entry_file] = pkt.score
    for hf, hsc in sorted(stage3_handler_scores.items(), key=lambda it: (-it[1], it[0]))[:8]:
        mono_cands = [
            s for s in index.callables_by_file.get(hf, ())
            if max(0, int(s.end_line or s.start_line or 1) - int(s.start_line or 1)) >= 400
            and s.id not in existing_ep_ids
            and (s.exported or s.kind == "route" or s.id in index.route_handler_ids)
        ]
        if mono_cands:
            best_m = max(
                mono_cands,
                key=lambda s: (int(s.kind == "route"), int(s.exported), int(s.end_line or 0) - int(s.start_line or 0)),
            )
            existing_ep_ids.add(best_m.id)
            top_ep_syms.append((hsc, best_m))

    for ep_sc, ep_sym in top_ep_syms:
        ep_span_self = max(0, int(ep_sym.end_line or ep_sym.start_line or 1) - int(ep_sym.start_line or 1))
        if ep_span_self >= 120 and ep_sym.id not in co_sel.per_sym_co:
            _et_s, elines_s, _ = file_cache.load_file(ep_sym.file)
            if elines_s:
                cached_s = co_sel.sym_best_crit.get(ep_sym.id)
                if cached_s is not None:
                    cln_s, lsc_s, llits_s = cached_s
                else:
                    self_pts = pinpoint_critical_lines(ep_sym, elines_s, lit_index.lit_weights, max_points=2)
                    cln_s, lsc_s, llits_s = self_pts[0] if self_pts else (int(ep_sym.start_line or 1), 0.0, [])
                emitter.emit(
                    entry_sym=ep_sym,
                    resolved_entry_line=int(ep_sym.start_line or 1),
                    co_sym=ep_sym,
                    crit_line=cln_s,
                    fwd_path=[ep_sym.id],
                    ekind="route" if (ep_sym.id in index.route_handler_ids or ep_sym.kind == "route") else "forward_entry",
                    raw_score=ep_sc * 0.90 + min(12.0, max(0.0, lsc_s) * 0.55),
                    matched_lits=list(dict.fromkeys([*llits_s, *co_sel.sym_matched_lits.get(ep_sym.id, ())]))[:8],
                )

        fq: deque[tuple[str, list[str]]] = deque([(ep_sym.id, [ep_sym.id])])
        fseen: set[str] = {ep_sym.id}
        fwd_cands: list[tuple[float, SymbolNode, int, list[str], list[str]]] = []
        while fq:
            cur_id, fpath = fq.popleft()
            hops = len(fpath) - 1
            if hops >= 2:
                continue
            for callee_id, _cln in index.fwd_edges.get(cur_id, ()):
                if callee_id in fseen:
                    continue
                fseen.add(callee_id)
                if len(fseen) > 140:
                    break
                callee_sym = graph.get_symbol(callee_id)
                if callee_sym is None or callee_sym.kind not in {"function", "method", "route"} or callee_sym.language == "external":
                    continue
                next_path = [*fpath, callee_id]
                if callee_sym.file != ep_sym.file:
                    _ct, clines, _csha = file_cache.load_file(callee_sym.file)
                    if clines:
                        cs = max(1, int(callee_sym.start_line or 1))
                        ce = min(len(clines), max(cs, int(callee_sym.end_line or cs)))
                        cbody = "\n".join(clines[cs - 1 : ce])
                        sec_hits = len(_STRICT_SECURITY_OP_RE.findall(cbody[:16000]))
                        cbase = co_sel.sym_base_scores.get(callee_sym.id, 0.0)
                        if cbase > 0 or sec_hits >= 2 or _HANDLER_FILE_RE.search(callee_sym.file):
                            cached_pt = co_sel.sym_best_crit.get(callee_sym.id)
                            c_pts = (
                                [cached_pt]
                                if cached_pt is not None
                                else pinpoint_critical_lines(callee_sym, clines, lit_index.lit_weights, max_points=2)
                            )
                            for idx_c, (cln_pt, lsc_pt, llits_pt) in enumerate(c_pts[:2]):
                                m_lits = list(dict.fromkeys([
                                    *llits_pt,
                                    *co_sel.sym_matched_lits.get(callee_sym.id, ()),
                                    *co_sel.sym_matched_lits.get(ep_sym.id, ()),
                                ]))[:8]
                                callee_ident_low = f"{callee_sym.file} {callee_sym.name}".lower()
                                callee_q_hits = sum(
                                    1 for pt in lit_index.priority_terms[:16]
                                    if len(pt) >= 4 and pt in callee_ident_low
                                )
                                ep_is_mono_disp = ep_span_self >= 200
                                callee_q_bonus = min(10.0, callee_q_hits * 3.0) if ep_is_mono_disp else 0.0
                                sc_fwd = (
                                    max(ep_sc * 0.85, cbase + 0.35 * ep_sc)
                                    + min(5.0, sec_hits * 0.5)
                                    + callee_q_bonus
                                    + min(14.0, max(0.0, lsc_pt) * 0.55)
                                    + (3.5 if hops == 0 else 1.5)
                                    - idx_c * 0.4
                                )
                                fwd_cands.append((sc_fwd, callee_sym, cln_pt, next_path, m_lits))
                if hops + 1 < 2 and len(fseen) < 96:
                    fq.append((callee_id, next_path))

        fwd_cands.sort(key=lambda item: (-item[0], len(item[3]), item[1].file, item[2]))
        emitted_fwd = 0
        fwd_emit_cap = 4 if ep_span_self >= 400 else 2
        seen_fwd_files: set[str] = set()
        for sc_fwd, callee_sym, cln_pt, next_path, m_lits in fwd_cands:
            if callee_sym.file in seen_fwd_files:
                continue
            resolved_ep_ln = int(ep_sym.start_line or 1)
            if len(next_path) >= 2 and ep_span_self >= 120:
                fe = graph.graph.get_edge_data(next_path[0], next_path[1]) or {}
                eln = int(fe.get("line", 0) or 0)
                if resolved_ep_ln + 30 <= eln <= int(ep_sym.end_line or eln):
                    resolved_ep_ln = eln
            if emitter.emit(
                entry_sym=ep_sym,
                resolved_entry_line=resolved_ep_ln,
                co_sym=callee_sym,
                crit_line=cln_pt,
                fwd_path=next_path,
                ekind="route" if (ep_sym.id in index.route_handler_ids or ep_sym.kind == "route") else "forward_entry",
                raw_score=sc_fwd,
                matched_lits=m_lits,
            ):
                seen_fwd_files.add(callee_sym.file)
                emitted_fwd += 1
                if emitted_fwd >= fwd_emit_cap:
                    break
    return ep_pool_scored
