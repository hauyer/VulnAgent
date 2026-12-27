"""Same-package caller preservation, PDG data-producer bridge, and final packet ranking."""

from __future__ import annotations

from collections import deque
from pathlib import Path
from typing import Sequence

from vulnagent.research.business_logic.graph_index import (
    PacketEmitter,
    SliceGraphIndex,
)
from vulnagent.research.business_logic.models import (
    BusinessLogicPacket,
    _DATA_PRODUCER_FILE_RE,
    _ENTRY_NAME_RE,
    _HANDLER_FILE_RE,
    _MAX_PACKETS,
    _SECURITY_HELPER_FILE_RE,
    _UTIL_WRAPPER_FILE_RE,
)
from vulnagent.research.business_logic.scoring import (
    CriticalOpSelection,
    LiteralScoreIndex,
)
from vulnagent.research.program_graph import MultiLangProgramGraph, SymbolNode


def preserve_same_package_security_callers(
    top_bridge_files: Sequence[str],
    file_best_pkt_score: dict[str, float],
    file_best_co_sym: dict[str, tuple[float, SymbolNode, int, list[str]]],
    existing_file_pairs: set[tuple[str, str]],
    graph: MultiLangProgramGraph,
    lit_index: LiteralScoreIndex,
    co_sel: CriticalOpSelection,
    index: SliceGraphIndex,
    emitter: PacketEmitter,
) -> None:
    """Keep co-located exported callers for top-5 security-helper modules."""
    same_pkg_emitted = 0
    for co_f in top_bridge_files[:5]:
        if same_pkg_emitted >= 2:
            break
        if not _SECURITY_HELPER_FILE_RE.search(co_f):
            continue
        co_parent = str(Path(co_f).parent).replace("\\", "/")
        if any(
            ep_x != co_f and str(Path(ep_x).parent).replace("\\", "/") == co_parent
            for ep_x, sf_x in existing_file_pairs
            if sf_x == co_f
        ):
            continue
        co_syms_f = index.callables_by_file.get(co_f, ())
        co_entry_sp = file_best_co_sym.get(co_f)
        if not co_syms_f or co_entry_sp is None:
            continue
        co_comb_sp, _co_sym_sp, _co_ln_sp, _ = co_entry_sp
        direct_same_pkg: list[tuple[int, float, float, SymbolNode, SymbolNode, int]] = []
        for cs_sp in co_syms_f:
            for caller_id, _cln in index.rev_edges.get(cs_sp.id, ()):
                caller_sym = graph.get_symbol(caller_id)
                if (
                    caller_sym is None
                    or caller_sym.file == co_f
                    or caller_sym.language == "external"
                    or caller_sym.kind not in {"function", "method", "route"}
                    or (caller_sym.file, co_f) in existing_file_pairs
                ):
                    continue
                if str(Path(caller_sym.file).parent).replace("\\", "/") != co_parent:
                    continue
                if not (caller_sym.exported or caller_sym.id in index.public_api_ids or _ENTRY_NAME_RE.match(caller_sym.name)):
                    continue
                c_pt = co_sel.sym_best_crit.get(cs_sp.id)
                use_cln = c_pt[0] if c_pt is not None else int(cs_sp.start_line or 1)
                rank_sc = (
                    co_sel.sym_base_scores.get(cs_sp.id, 0.0)
                    + co_sel.sym_base_scores.get(caller_sym.id, 0.0) * 0.5
                    + (3.0 if caller_sym.exported else 0.0)
                )
                direct_same_pkg.append((
                    1 if _HANDLER_FILE_RE.search(caller_sym.file) else 0,
                    lit_index.file_query_score.get(caller_sym.file, 0.0),
                    rank_sc,
                    caller_sym,
                    cs_sp,
                    use_cln,
                ))
        if not direct_same_pkg:
            continue
        direct_same_pkg.sort(key=lambda item: (-item[0], -item[1], -item[2], item[3].file, item[3].start_line, item[4].start_line))
        _ih, _fq, _rsc, best_caller, best_callee, best_cln = direct_same_pkg[0]
        sp_sc = max(file_best_pkt_score.get(co_f, 0.0), co_comb_sp) - 3.0
        sp_lits = list(dict.fromkeys([
            *co_sel.sym_matched_lits.get(best_callee.id, ()),
            *co_sel.sym_matched_lits.get(best_caller.id, ()),
        ]))[:8]
        if emitter.emit(
            entry_sym=best_caller,
            resolved_entry_line=int(best_caller.start_line or 1),
            co_sym=best_callee,
            crit_line=best_cln,
            fwd_path=[best_caller.id, best_callee.id],
            ekind="same_pkg_caller",
            raw_score=sp_sc,
            matched_lits=sp_lits,
        ):
            existing_file_pairs.add((best_caller.file, co_f))
            same_pkg_emitted += 1


def bridge_pdg_data_producers(
    top_bridge_files: Sequence[str],
    file_best_pkt_score: dict[str, float],
    file_best_co_sym: dict[str, tuple[float, SymbolNode, int, list[str]]],
    existing_file_pairs: set[tuple[str, str]],
    graph: MultiLangProgramGraph,
    lit_index: LiteralScoreIndex,
    co_sel: CriticalOpSelection,
    index: SliceGraphIndex,
    emitter: PacketEmitter,
) -> None:
    """Bridge top handler files to query-relevant data-store/config producers."""
    data_prod_emitted = 0
    for dst_f in top_bridge_files[:3]:
        if data_prod_emitted >= 1:
            break
        if (
            dst_f not in file_best_pkt_score
            or not _HANDLER_FILE_RE.search(dst_f)
            or _DATA_PRODUCER_FILE_RE.search(dst_f)
        ):
            continue
        dst_entry = file_best_co_sym.get(dst_f)
        if dst_entry is None:
            continue
        dst_ids = [
            s.id for s in sorted(
                index.callables_by_file.get(dst_f, ()),
                key=lambda sym: (-co_sel.sym_base_scores.get(sym.id, 0.0), sym.start_line),
            )[:48]
        ]
        if not dst_ids:
            continue
        q_dp: deque[tuple[str, list[str]]] = deque([(eid, [eid]) for eid in dst_ids])
        seen_dp: set[str] = set(dst_ids)
        best_dp_by_file: dict[str, tuple[float, SymbolNode, list[str]]] = {}
        while q_dp:
            cid, cpath = q_dp.popleft()
            if len(cpath) - 1 >= 3:
                continue
            for nid, _ln in index.fwd_edges.get(cid, ()):
                if nid in seen_dp:
                    continue
                seen_dp.add(nid)
                if len(seen_dp) > 520:
                    break
                nsym = graph.get_symbol(nid)
                if nsym is None or nsym.language == "external" or nsym.kind not in {"function", "method", "route"}:
                    continue
                npath = [*cpath, nid]
                nf = nsym.file
                if (
                    nf != dst_f
                    and (nf, dst_f) not in existing_file_pairs
                    and _DATA_PRODUCER_FILE_RE.search(nf)
                    and not _UTIL_WRAPPER_FILE_RE.search(nf)
                    and lit_index.file_query_score.get(nf, 0.0) > 0
                ):
                    fq_sc = max(file_best_pkt_score.get(nf, 0.0), lit_index.file_query_score.get(nf, 0.0) * 1.5)
                    cand_rank = fq_sc + co_sel.sym_base_scores.get(nid, 0.0) - 2.0 * (len(npath) - 1)
                    prev = best_dp_by_file.get(nf)
                    if prev is None or cand_rank > prev[0]:
                        best_dp_by_file[nf] = (cand_rank, nsym, npath)
                if len(npath) - 1 < 3:
                    q_dp.append((nid, npath))
        if not best_dp_by_file:
            continue
        ranked_dp = sorted(best_dp_by_file.items(), key=lambda it: (-it[1][0], it[0]))
        src_f, (_cr, src_node, rev_call_path) = ranked_dp[0]
        dst_comb, dst_sym_best, dst_ln_best, _ = dst_entry
        dp_sc = max(
            0.48 * max(file_best_pkt_score.get(src_f, 0.0), lit_index.file_query_score.get(src_f, 0.0) * 1.5)
            + 0.50 * max(file_best_pkt_score[dst_f], dst_comb)
            + 2.0,
            file_best_pkt_score[dst_f] - 4.0,
        )
        dp_lits = list(dict.fromkeys([
            *co_sel.sym_matched_lits.get(src_node.id, ()),
            *co_sel.sym_matched_lits.get(dst_sym_best.id, ()),
        ]))[:8]
        if emitter.emit(
            entry_sym=src_node,
            resolved_entry_line=int(src_node.start_line or 1),
            co_sym=dst_sym_best,
            crit_line=dst_ln_best,
            fwd_path=list(reversed(rev_call_path)),
            ekind="data_producer_call",
            raw_score=dp_sc,
            matched_lits=dp_lits,
        ):
            existing_file_pairs.add((src_f, dst_f))
            data_prod_emitted += 1


def rank_and_diversify_packets(
    packets: list[BusinessLogicPacket], *, top_n: int | None
) -> tuple[BusinessLogicPacket, ...]:
    """Final deterministic ranking and strict subsystem/sink diversity caps."""
    packets.sort(
        key=lambda p: (
            -p.score,
            p.hop_count,
            p.entry_file,
            p.entry_line,
            p.sink_file,
            p.sink_line,
        )
    )
    diverse: list[BusinessLogicPacket] = []
    sink_file_counts: dict[str, int] = {}
    same_file_sink_counts: dict[str, int] = {}
    same_file_sink_locs: set[tuple[str, int]] = set()
    pair_counts: dict[tuple[str, str], int] = {}
    sym_pair_counts: dict[tuple[str, str], int] = {}
    overflow: list[BusinessLogicPacket] = []
    for pkt in packets:
        pk = (pkt.entry_file, pkt.sink_file)
        is_same_file = pkt.entry_file == pkt.sink_file
        spk = (pkt.entry_node, pkt.sink_symbol)
        spk_cap = 3 if (pkt.hop_count == 0 and is_same_file) else 2
        pair_cap = 4 if is_same_file else 3
        sf_loc = (pkt.sink_file, pkt.sink_line)
        if (
            sink_file_counts.get(pkt.sink_file, 0) < 10
            and (not is_same_file or same_file_sink_counts.get(pkt.sink_file, 0) < 4)
            and (not is_same_file or sf_loc not in same_file_sink_locs)
            and pair_counts.get(pk, 0) < pair_cap
            and sym_pair_counts.get(spk, 0) < spk_cap
        ):
            sink_file_counts[pkt.sink_file] = sink_file_counts.get(pkt.sink_file, 0) + 1
            if is_same_file:
                same_file_sink_counts[pkt.sink_file] = same_file_sink_counts.get(pkt.sink_file, 0) + 1
                same_file_sink_locs.add(sf_loc)
            pair_counts[pk] = pair_counts.get(pk, 0) + 1
            sym_pair_counts[spk] = sym_pair_counts.get(spk, 0) + 1
            diverse.append(pkt)
        else:
            overflow.append(pkt)
    ordered = diverse + overflow
    if top_n is not None:
        ordered = ordered[: max(0, int(top_n))]
    return tuple(ordered[:_MAX_PACKETS])
