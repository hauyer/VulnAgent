"""Stage 1 & 2: IDF literal weighting, critical-line pinpointing, and taint checks."""

from __future__ import annotations

from dataclasses import dataclass
import math
from pathlib import Path
import re
from typing import Sequence

from vulnagent.research.business_logic.models import (
    SourceFileCache,
    _AUTH_DECISION_ASSIGN_RE,
    _CONTROL_PREDICATE_RE,
    _DOCSTRING_TRIPLE_RE,
    _ERROR_RECOVERY_RE,
    _EXEC_SECURITY_CALL_RE,
    _FAILOPEN_OPERATOR_RE,
    _HANDLER_FILE_RE,
    _HIGH_SEV_EXEC_RE,
    _KEEP_HIGH_DF_TERMS,
    _METADATA_LINE_RE,
    _NOISE_LINE_RE,
    _PARAM_IDENT_RE,
    _PARAM_STOPWORDS,
    _PRIMARY_DISPATCH_RE,
    _SECURITY_BINDING_KWARG_RE,
    _STRICT_SECURITY_OP_RE,
    _TAINT_ASSIGN_RE,
    _TAINT_DESTRUCT_RE,
    _UNTRUSTED_HINT_RE,
    _expand_identifier_variants,
    _extract_param_names,
)
from vulnagent.research.program_graph import (
    _SECURITY_SHORT_ACRONYMS,
    SymbolNode,
    extract_content_anchor_literals,
    extract_query_priority_terms,
)


@dataclass(frozen=True, slots=True)
class LiteralScoreIndex:
    """IDF-weighted query literals and file-level query relevance scores."""

    priority_terms: tuple[str, ...]
    lit_weights: tuple[tuple[str, float, str], ...]
    filename_lits: tuple[str, ...]
    active_files: frozenset[str]
    file_query_score: dict[str, float]


@dataclass(slots=True)
class CriticalOpSelection:
    """Stage 2 critical-operation candidates and per-symbol scoring metadata."""

    top_co: list[tuple[float, SymbolNode, int, list[str]]]
    per_sym_co: dict[str, int]
    sym_base_scores: dict[str, float]
    sym_matched_lits: dict[str, list[str]]
    sym_best_crit: dict[str, tuple[int, float, list[str]]]
    symbols_scored: int


def build_literal_index(
    file_cache: SourceFileCache,
    indexed_files: Sequence[str],
    query_text: str,
) -> LiteralScoreIndex | None:
    """Stage 1: compute IDF-weighted query literals and active file scores."""
    literals = extract_content_anchor_literals(query_text, max_literals=24)
    priority_terms = extract_query_priority_terms(query_text, max_terms=20)
    if (not literals and not priority_terms) or not indexed_files:
        return None

    lit_specs: list[tuple[str, str]] = []
    seen_l: set[str] = set()
    for lit, kind in literals:
        low = lit.lower()
        if low not in seen_l:
            seen_l.add(low)
            lit_specs.append((low, kind))
        for vlow, vkind in _expand_identifier_variants(lit, kind):
            if vlow not in seen_l:
                seen_l.add(vlow)
                lit_specs.append((vlow, vkind))
    for term in priority_terms:
        low = term.lower()
        if (len(low) >= 4 or low in _SECURITY_SHORT_ACRONYMS) and low not in seen_l:
            seen_l.add(low)
            lit_specs.append((low, "term"))

    doc_freq: dict[str, int] = {}
    file_low_cache: dict[str, str] = {}
    for rel in indexed_files:
        text, _lines, _sha = file_cache.load_file(rel)
        if not text:
            continue
        tlow = text.lower()
        file_low_cache[rel] = tlow
        rlow = rel.lower()
        for low, _kind in lit_specs:
            if low in tlow or low in rlow:
                doc_freq[low] = doc_freq.get(low, 0) + 1

    n_docs = max(1, len(file_low_cache))
    kind_mult = {
        "filename": 7.5,
        "route_path": 6.5,
        "dotted": 5.8,
        "compound": 4.4,
        "camel": 4.0,
        "variant": 3.2,
        "member": 2.6,
        "term": 1.6,
    }
    lit_weights: list[tuple[str, float, str]] = []
    filename_lits: list[str] = []
    for low, kind in lit_specs:
        df = doc_freq.get(low, 0)
        if kind == "filename":
            filename_lits.append(low)
        if df == 0 and kind != "filename":
            continue
        if kind == "term" and low not in _KEEP_HIGH_DF_TERMS and df > max(40, int(n_docs * 0.28)):
            continue
        idf = math.log((n_docs + 1.0) / (df + 1.0)) + 0.3
        rarity = (
            1.6
            if (kind in {"route_path", "dotted", "compound", "camel", "variant"} and df <= 25)
            else 1.0
        )
        lit_weights.append((low, kind_mult.get(kind, 1.5) * idf * rarity, kind))

    if not lit_weights:
        return None
    lit_weights.sort(key=lambda item: (-item[1], item[0]))

    active_files: set[str] = set()
    file_query_score: dict[str, float] = {}
    for rel, tlow in file_low_cache.items():
        rlow = rel.lower()
        fscore = 0.0
        for fn in filename_lits:
            if rlow.endswith("/" + fn) or rlow == fn:
                fscore += 18.0
        for low, weight, _k in lit_weights:
            if low in rlow:
                fscore += weight * 1.4
            elif low in tlow:
                fscore += weight * 0.7
        if fscore > 0:
            if _HANDLER_FILE_RE.search(rel):
                fscore += 2.5
            active_files.add(rel)
            file_query_score[rel] = fscore

    return LiteralScoreIndex(
        priority_terms=tuple(priority_terms),
        lit_weights=tuple(lit_weights),
        filename_lits=tuple(filename_lits),
        active_files=frozenset(active_files),
        file_query_score=file_query_score,
    )


def pinpoint_critical_lines(
    sym: SymbolNode,
    lines: list[str],
    lit_weights: Sequence[tuple[str, float, str]],
    *,
    max_points: int = 3,
) -> list[tuple[int, float, list[str]]]:
    """Pinpoint up to ``max_points`` non-adjacent tainted decision/operation lines inside ``sym``."""
    start = max(1, int(sym.start_line or 1))
    end = min(len(lines), max(start, int(sym.end_line or start)))
    if start > len(lines):
        return [(start, 0.0, [])]

    body_low = [lines[ln - 1].lower() for ln in range(start, end + 1)]
    n = len(body_low)
    sig_end_offset = 0
    if n >= 4:
        first_raw = lines[start - 1]
        if re.match(
            r"^\s*(?:export\s+(?:default\s+)?)?(?:(?:public|private|protected|static|async|override)\s+)*"
            r"(?:def|function|func)\b|^\s*(?:(?:public|private|protected|static|async)\s+)*[A-Za-z_$][\w$]*\s*\(",
            first_raw,
        ):
            paren_bal = first_raw.count("(") - first_raw.count(")")
            cur = 0
            while paren_bal > 0 and cur + 1 < min(n, 60):
                cur += 1
                rline = lines[start + cur - 1]
                paren_bal += rline.count("(") - rline.count(")")
            sig_end_offset = cur
            doc_idx = sig_end_offset + 1
            while doc_idx < min(n, sig_end_offset + 5) and not lines[start + doc_idx - 1].strip():
                doc_idx += 1
            if doc_idx < n and _DOCSTRING_TRIPLE_RE.match(lines[start + doc_idx - 1]):
                delim = '"""' if '"""' in lines[start + doc_idx - 1] else "'''"
                if lines[start + doc_idx - 1].count(delim) >= 2:
                    sig_end_offset = doc_idx
                else:
                    doc_idx += 1
                    while doc_idx < min(n, sig_end_offset + 120):
                        if delim in lines[start + doc_idx - 1]:
                            sig_end_offset = doc_idx
                            break
                        doc_idx += 1

    head_blob = "\n".join(lines[start - 1 : min(end, start + max(3, sig_end_offset + 1))])
    tainted_vars: set[str] = {
        p.lower() for p in _extract_param_names(sym.signature, head_blob) if len(p) >= 2
    }
    for um in _UNTRUSTED_HINT_RE.finditer(head_blob):
        tainted_vars.add(um.group(0).lower())

    ranked: list[tuple[float, int, list[str]]] = []
    raw_stem = Path(sym.file).stem.lower()
    self_file_stems = {
        raw_stem,
        raw_stem.replace("_", "-"),
        raw_stem.replace("-", "_"),
        re.sub(r"[^a-z0-9]+", "", raw_stem),
    } - {"", "index", "main", "server", "app", "utils", "config"}

    for offset in range(n):
        ln = start + offset
        if n >= 4 and offset <= sig_end_offset:
            continue
        raw_line = lines[ln - 1]
        if not raw_line.strip() or _NOISE_LINE_RE.match(raw_line):
            continue
        low = body_low[offset]
        unquoted_low = re.sub(
            r"""(?:"[^"\\]*(?:\\.[^"\\]*)*"|'[^'\\]*(?:\\.[^'\\]*)*'|`[^`\\]*(?:\\.[^`\\]*)*`)""",
            " ",
            low,
        )
        line_uses_taint = False
        if tainted_vars:
            line_tokens = {tok.lower() for tok in _PARAM_IDENT_RE.findall(raw_line)}
            if line_tokens & tainted_vars:
                line_uses_taint = True
            if len(tainted_vars) < 40:
                dm = _TAINT_DESTRUCT_RE.match(raw_line)
                if dm:
                    rhs_toks = {tok.lower() for tok in _PARAM_IDENT_RE.findall(dm.group(2))}
                    if rhs_toks & tainted_vars:
                        for seg in dm.group(1).split(","):
                            lhs_part = seg.split("=", 1)[0].strip()
                            lhs_name = lhs_part.split(":")[-1].strip()
                            if len(lhs_name) >= 2 and lhs_name.lower() not in _PARAM_STOPWORDS:
                                tainted_vars.add(lhs_name.lower())
                else:
                    am = _TAINT_ASSIGN_RE.match(raw_line)
                    if am:
                        lhs_name = am.group(1).lower()
                        rhs_toks = {tok.lower() for tok in _PARAM_IDENT_RE.findall(am.group(2))}
                        if lhs_name not in _PARAM_STOPWORDS and (
                            rhs_toks & tainted_vars or bool(_UNTRUSTED_HINT_RE.search(am.group(2)))
                        ):
                            tainted_vars.add(lhs_name)

        score = 0.0
        hits: list[str] = []
        exact_lit_score = 0.0
        for lit_low, weight, kind in lit_weights:
            if kind == "filename":
                continue
            if lit_low in low:
                mult = (
                    3.6 if kind == "route_path"
                    else (
                        3.4 if kind in {"dotted", "compound", "camel"}
                        else (2.4 if kind in {"member", "variant"} else 1.4)
                    )
                )
                stem_scale = 0.15 if (lit_low in self_file_stems and lit_low not in unquoted_low) else 1.0
                exact_lit_score += weight * mult * stem_scale
                hits.append(lit_low)
        score += exact_lit_score

        ctx_lo = max(0, offset - 1)
        ctx_hi = min(n, offset + 2)
        ctx_blob = " ".join(body_low[ctx_lo:ctx_hi])
        unquoted_ctx = re.sub(
            r"""(?:"[^"\\]*(?:\\.[^"\\]*)*"|'[^'\\]*(?:\\.[^'\\]*)*'|`[^`\\]*(?:\\.[^`\\]*)*`)""",
            " ",
            ctx_blob,
        )
        for lit_low, weight, kind in lit_weights:
            if kind == "filename":
                continue
            if lit_low not in hits and lit_low in ctx_blob:
                stem_scale = 0.15 if (lit_low in self_file_stems and lit_low not in unquoted_ctx) else 1.0
                score += weight * 0.55 * stem_scale

        dec_hits = len(_STRICT_SECURITY_OP_RE.findall(raw_line))
        if dec_hits:
            score += min(3.2, dec_hits * 0.9)
        has_ctrl = bool(_CONTROL_PREDICATE_RE.search(raw_line))
        if has_ctrl:
            score += 1.4
            if exact_lit_score > 0:
                score += 2.8
        if _FAILOPEN_OPERATOR_RE.search(raw_line):
            score += 1.8 if exact_lit_score > 0 else 0.7
        if _AUTH_DECISION_ASSIGN_RE.search(raw_line):
            score += 6.0
        if _SECURITY_BINDING_KWARG_RE.search(raw_line):
            score += 22.0 if exact_lit_score > 0 else 12.0
        has_exec_call = bool(_EXEC_SECURITY_CALL_RE.search(raw_line))
        if has_exec_call:
            score += 2.6
            if _HIGH_SEV_EXEC_RE.search(raw_line):
                score += 16.5
            if (dec_hits or line_uses_taint) and re.search(
                r"\bawait\s+[A-Za-z_$][\w$.]*\s*\(", raw_line
            ):
                score += 3.5
        if _PRIMARY_DISPATCH_RE.search(raw_line):
            disp_tainted = line_uses_taint
            if not disp_tainted and tainted_vars:
                arg_win = "\n".join(lines[ln : min(end, ln + 6)])
                arg_toks = {tok.lower() for tok in _PARAM_IDENT_RE.findall(arg_win)}
                if arg_toks & tainted_vars:
                    disp_tainted = True
            if disp_tainted or has_exec_call or dec_hits:
                score += 18.0 if disp_tainted else 8.5
        if _ERROR_RECOVERY_RE.search(raw_line):
            score -= 6.0
        elif offset >= 3:
            prev_catch_win = "\n".join(lines[max(start - 1, ln - 7) : ln - 1])
            if re.search(r"\bcatch\s*\(", prev_catch_win) and _ERROR_RECOVERY_RE.search(prev_catch_win):
                score -= 10.0
        if line_uses_taint:
            if has_exec_call or has_ctrl or dec_hits:
                score += 2.2
            if exact_lit_score > 0:
                score += 1.5
        if _METADATA_LINE_RE.match(raw_line):
            score -= 9.0
        if n >= 45 and offset <= 2 and not re.search(r"\bawait\s+[A-Za-z_$][\w$.]*\s*\(", raw_line):
            score -= 4.5
        if offset > 0 and re.match(r"^\s*(?:&&|\|\||\?\?|\?|:)", raw_line):
            prev_raw = lines[ln - 2] if ln >= 2 else ""
            if re.search(r"\bif\s*\(|\breturn\b|=\s*$", prev_raw):
                score += 0.8
        ranked.append((score, ln, hits))

    if not ranked:
        return [(start, 0.0, [])]
    ranked.sort(key=lambda item: (-item[0], item[1]))
    picked: list[tuple[int, float, list[str]]] = []
    cap = max_points if n >= 28 else (2 if n >= 14 else 1)
    min_sep = max(5, min(14, n // 15)) if n >= 90 else 4
    await_cand: tuple[int, float, list[str]] | None = None
    if n >= 40:
        fallback_await: tuple[int, float, list[str]] | None = None
        for sc, ln, hits in ranked:
            if re.search(r"\bawait\s+[A-Za-z_$][\w$.]*\s*\(", lines[ln - 1]):
                prev_win = "\n".join(lines[max(start - 1, ln - 8) : ln - 1])
                in_catch_recovery = bool(
                    re.search(r"\bcatch\s*\(", prev_win)
                    and _ERROR_RECOVERY_RE.search(prev_win)
                )
                if not in_catch_recovery:
                    await_cand = (ln, sc, hits)
                    break
                if fallback_await is None:
                    fallback_await = (ln, sc, hits)
        if await_cand is None:
            await_cand = fallback_await
    primary_cap = cap - 1 if (await_cand is not None and cap >= 3) else cap
    for sc, ln, hits in ranked:
        if any(abs(ln - prev_ln) < min_sep for prev_ln, _psc, _ in picked):
            continue
        picked.append((ln, sc, hits))
        if len(picked) >= primary_cap:
            break
    if await_cand is not None and len(picked) < cap:
        aln, asc, ahits = await_cand
        if all(abs(aln - prev_ln) >= 4 for prev_ln, _psc, _ in picked):
            picked.append((aln, asc, ahits))
        else:
            for sc, ln, hits in ranked:
                if any(abs(ln - prev_ln) < min_sep for prev_ln, _psc, _ in picked):
                    continue
                picked.append((ln, sc, hits))
                if len(picked) >= cap:
                    break
    return picked or [(start, 0.0, [])]


def score_critical_operations(
    file_cache: SourceFileCache,
    all_callables: Sequence[SymbolNode],
    lit_index: LiteralScoreIndex,
) -> CriticalOpSelection:
    """Stage 2: score callable symbols and apply two-pass diversity selection."""
    scored_co: list[tuple[float, SymbolNode, int, list[str]]] = []
    file_active_syms: dict[str, int] = {}
    sym_base_scores: dict[str, float] = {}
    sym_matched_lits: dict[str, list[str]] = {}
    sym_best_crit: dict[str, tuple[int, float, list[str]]] = {}
    symbols_scored = 0

    for sym in all_callables:
        if sym.file not in lit_index.active_files:
            continue
        _text, lines, _sha = file_cache.load_file(sym.file)
        if not lines:
            continue
        symbols_scored += 1
        s = max(1, int(sym.start_line or 1))
        e = min(len(lines), max(s, int(sym.end_line or s)))
        body = "\n".join(lines[s - 1 : e])
        body_low = body.lower()
        name_low = f"{sym.file} {sym.qualname}".lower()
        rel_low = sym.file.lower()

        sym_score = 0.0
        matched: list[str] = []
        for fn in lit_index.filename_lits:
            if rel_low.endswith("/" + fn) or rel_low == fn:
                sym_score += 18.0
                matched.append(fn)
        for low, weight, _kind in lit_index.lit_weights:
            in_name = low in name_low
            in_body = low in body_low
            if in_name or in_body:
                mult = 1.8 if in_name else 1.0
                sym_score += weight * mult
                matched.append(low)
        if sym_score <= 0:
            continue
        file_active_syms[sym.file] = file_active_syms.get(sym.file, 0) + 1
        dec_count = len(_STRICT_SECURITY_OP_RE.findall(body[:24000]))
        sym_score += min(6.0, dec_count * 0.45)
        if _HANDLER_FILE_RE.search(sym.file):
            sym_score += 2.2
        distinct_hits = len(set(matched))
        if distinct_hits >= 2:
            sym_score += min(10.0, (distinct_hits - 1) * 3.0)

        sym_base_scores[sym.id] = sym_score
        sym_matched_lits[sym.id] = list(dict.fromkeys(matched))[:8]
        crit_points = pinpoint_critical_lines(sym, lines, lit_index.lit_weights, max_points=3)
        if crit_points:
            sym_best_crit[sym.id] = crit_points[0]
        for idx_pt, (crit_line, line_score, line_lits) in enumerate(crit_points):
            all_matched = list(dict.fromkeys([*line_lits, *matched]))[:8]
            combined = sym_score + min(14.0, max(0.0, line_score) * 0.55) - idx_pt * 0.35
            scored_co.append((combined, sym, crit_line, all_matched))

    scored_co.sort(key=lambda item: (-item[0], item[1].file, item[1].start_line, item[1].id))
    top_co: list[tuple[float, SymbolNode, int, list[str]]] = []
    per_file_co: dict[str, int] = {}
    per_sym_co: dict[str, int] = {}
    seen_co_loc: set[tuple[str, int]] = set()
    deferred_co: list[tuple[float, SymbolNode, int, list[str]]] = []
    for item in scored_co:
        sym = item[1]
        f = sym.file
        loc_key = (f, item[2])
        if loc_key in seen_co_loc:
            continue
        if per_sym_co.get(sym.id, 0) >= 2:
            if per_sym_co.get(sym.id, 0) < 3:
                deferred_co.append(item)
            continue
        if per_file_co.get(f, 0) >= 6:
            continue
        seen_co_loc.add(loc_key)
        per_sym_co[sym.id] = per_sym_co.get(sym.id, 0) + 1
        per_file_co[f] = per_file_co.get(f, 0) + 1
        top_co.append(item)
        if len(top_co) >= 92:
            break
    top_sym_per_file: dict[str, str] = {}
    for item in scored_co:
        if item[1].file not in top_sym_per_file:
            top_sym_per_file[item[1].file] = item[1].id
    for item in deferred_co:
        if len(top_co) >= 108:
            break
        sym = item[1]
        f = sym.file
        loc_key = (f, item[2])
        if loc_key in seen_co_loc:
            continue
        if per_sym_co.get(sym.id, 0) >= 3 or per_file_co.get(f, 0) >= 8:
            continue
        _ftxt, flines, _fsha = file_cache.load_file(f)
        pt_line = flines[item[2] - 1] if 1 <= item[2] <= len(flines) else ""
        sym_span = max(0, int(sym.end_line or sym.start_line or 1) - int(sym.start_line or 1))
        is_primary_await = (
            top_sym_per_file.get(f) == sym.id
            and sym_span >= 40
            and bool(re.search(r"\bawait\s+[A-Za-z_$][\w$.]*\s*\(", pt_line))
        )
        penalty = 0.0 if (file_active_syms.get(f, 0) <= 3 or is_primary_await) else 5.5
        seen_co_loc.add(loc_key)
        per_sym_co[sym.id] = per_sym_co.get(sym.id, 0) + 1
        per_file_co[f] = per_file_co.get(f, 0) + 1
        top_co.append((item[0] - penalty, sym, item[2], item[3]))

    return CriticalOpSelection(
        top_co=top_co,
        per_sym_co=per_sym_co,
        sym_base_scores=sym_base_scores,
        sym_matched_lits=sym_matched_lits,
        sym_best_crit=sym_best_crit,
        symbols_scored=symbols_scored,
    )


def check_slice_taint(
    file_cache: SourceFileCache,
    entry_sym: SymbolNode,
    sink_sym: SymbolNode,
    sink_line: int,
    path_nodes: Sequence[SymbolNode],
) -> tuple[bool, tuple[str, ...]]:
    """Lightweight parameter-to-decision taint flow check along the slice."""
    _etext, elines, _ = file_cache.load_file(entry_sym.file)
    e_head = "\n".join(elines[max(0, entry_sym.start_line - 1) : entry_sym.start_line + 2])
    params = _extract_param_names(entry_sym.signature, e_head)

    _stext, slines, _ = file_cache.load_file(sink_sym.file)
    win_lo = max(0, sink_line - 4)
    win_hi = min(len(slines), sink_line + 3)
    sink_win = "\n".join(slines[win_lo:win_hi])
    sink_low = sink_win.lower()

    matched: list[str] = []
    for p in params:
        if re.search(rf"\b{re.escape(p)}\b", sink_win):
            matched.append(p)
    if not matched:
        for m in _UNTRUSTED_HINT_RE.finditer(sink_win):
            tok = m.group(0)
            if tok not in matched:
                matched.append(tok)
            if len(matched) >= 6:
                break
    has_var_flow = bool(matched) and bool(
        re.search(r"[A-Za-z_][A-Za-z0-9_]*\s*(?:\.|\[|\(|===|!==|==|!=|\?)", sink_low)
    )
    return has_var_flow, tuple(matched[:6])
