"""Tree-sitter C/C++ AST structural repair invariant analyzer (0 LLM tokens).

Given a crashing C/C++ source location ``(file, line)``, parses the enclosing
function AST via Tree-sitter (``tree_sitter_c`` / ``tree_sitter_cpp``) and
computes two deterministic, target-agnostic structural repair briefings:

1. **Function-Wide Sibling Bounds Hazards**: identifies base pointers and
   offset/index variables accessed at the crash line, then audits *every*
   sibling subscript, pointer-offset, and memory-copy site in the same
   function for missing bounds checks (preventing partial single-line fixes
   that immediately crash at a downstream sibling offset in the same parser).
2. **Allocation-to-Early-Return Ownership / Leak Map**: locates local heap
   allocations and thread spawns inside the enclosing function and flags early
   ``return`` paths that bypass deallocation/join cleanup (preventing patches
   that fix a crash while introducing a LeakSanitizer failure).
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
from typing import Any, Sequence

from vulnagent.research.program_graph import _ts_keepalive, _ts_parser, _ts_text

__all__ = [
    "AllocationSite",
    "EarlyReturnHazard",
    "FunctionRepairInvariants",
    "SiblingBoundsHazard",
    "analyze_c_function_invariants",
    "format_repair_invariants_brief",
]

_MEM_COPY_FUNCS = frozenset({
    "memcpy", "memmove", "memset", "strcpy", "strncpy", "strcat", "strncat",
    "sprintf", "snprintf", "bcopy", "memcmp", "strncmp", "fread",
})
_ALLOC_FUNC_RE = re.compile(
    r"(?:^|_)(?:malloc|calloc|realloc|strdup|strndup|alloc|mallocz|new|create|init)$",
    re.IGNORECASE,
)
_FREE_FUNC_RE = re.compile(
    r"(?:^|_)(?:free|destroy|unref|release|close|cleanup|delete|join)$",
    re.IGNORECASE,
)
_LENGTH_HINT_RE = re.compile(
    r"\b[A-Za-z_][A-Za-z0-9_]*(?:len|size|cap|max|end|count|avail|rem|remaining|limit|bound|num|total)\b",
    re.IGNORECASE,
)
_BOUNDS_OP_RE = re.compile(r"(?:<=|>=|<|>)")
_IDENT_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]{1,40})\b")
_C_STOPWORDS = frozenset({
    "if", "else", "for", "while", "switch", "case", "return", "break", "continue",
    "goto", "sizeof", "struct", "union", "enum", "typedef", "const", "static",
    "unsigned", "signed", "void", "char", "short", "int", "long", "float", "double",
    "bool", "size_t", "ssize_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t",
    "int8_t", "int16_t", "int32_t", "int64_t", "NULL", "nullptr", "true", "false",
    "u_int8_t", "u_int16_t", "u_int32_t", "u_char", "auto", "std",
})


@dataclass(frozen=True, slots=True)
class SiblingBoundsHazard:
    """A sibling memory/offset access in the same function as the crash site."""

    line: int
    kind: str  # subscript | pointer_arith | mem_copy
    expression: str
    shared_vars: tuple[str, ...]
    locally_guarded: bool
    position: str  # upstream | downstream

    def as_dict(self) -> dict[str, Any]:
        return {
            "line": self.line,
            "kind": self.kind,
            "expression": self.expression,
            "shared_vars": list(self.shared_vars),
            "locally_guarded": self.locally_guarded,
            "position": self.position,
        }


@dataclass(frozen=True, slots=True)
class AllocationSite:
    """One local heap allocation or resource acquisition inside the function."""

    line: int
    var_name: str
    allocator: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "line": self.line,
            "var_name": self.var_name,
            "allocator": self.allocator,
        }


@dataclass(frozen=True, slots=True)
class EarlyReturnHazard:
    """An early return path that exits while local allocations remain live."""

    line: int
    statement: str
    potentially_leaked_vars: tuple[str, ...]

    def as_dict(self) -> dict[str, Any]:
        return {
            "line": self.line,
            "statement": self.statement,
            "potentially_leaked_vars": list(self.potentially_leaked_vars),
        }


@dataclass(frozen=True, slots=True)
class FunctionRepairInvariants:
    """Complete AST-computed repair invariant summary for a crashing C/C++ function."""

    file: str
    function_name: str
    start_line: int
    end_line: int
    crash_line: int
    crash_vars: tuple[str, ...] = ()
    sibling_hazards: tuple[SiblingBoundsHazard, ...] = ()
    allocations: tuple[AllocationSite, ...] = ()
    cleanup_labels: tuple[str, ...] = ()
    early_return_hazards: tuple[EarlyReturnHazard, ...] = ()
    error: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema": "c-invariant-repair/1",
            "file": self.file,
            "function_name": self.function_name,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "crash_line": self.crash_line,
            "crash_vars": list(self.crash_vars),
            "sibling_hazards": [h.as_dict() for h in self.sibling_hazards],
            "unguarded_sibling_count": sum(
                1 for h in self.sibling_hazards if not h.locally_guarded
            ),
            "allocations": [a.as_dict() for a in self.allocations],
            "cleanup_labels": list(self.cleanup_labels),
            "early_return_hazards": [e.as_dict() for e in self.early_return_hazards],
            "error": self.error,
        }


def _strip_c_comments(text: str) -> str:
    no_block = re.sub(r"/\*.*?\*/", " ", text or "", flags=re.DOTALL)
    return re.sub(r"//[^\n]*", " ", no_block)


def _extract_idents(text: str) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for m in _IDENT_RE.finditer(_strip_c_comments(text)):
        tok = m.group(1)
        if tok in _C_STOPWORDS or tok.isdigit():
            continue
        if tok not in seen:
            seen.add(tok)
            out.append(tok)
    return out


def _function_name_from_node(fn_node: Any, raw_bytes: bytes) -> str:
    decl = fn_node.child_by_field_name("declarator")
    if decl is None:
        return ""
    text = _ts_text(decl, raw_bytes)
    m = re.search(r"([A-Za-z_~][A-Za-z0-9_:~]*)\s*\(", text)
    return m.group(1).strip() if m else text[:60].strip()


def _has_local_bounds_guard(
    lines: Sequence[str],
    site_line: int,
    shared_vars: Sequence[str],
    func_start: int,
) -> bool:
    """Check whether a preceding/enclosing if-guard within 10 lines checks bounds."""
    lo = max(func_start, site_line - 10)
    window = "\n".join(lines[lo - 1 : site_line])
    if "if" not in window:
        return False
    for ln in range(site_line - 1, lo - 1, -1):
        txt = lines[ln - 1]
        if "if" not in txt:
            continue
        # Combine up to 3 lines for multiline if-conditions.
        cond_blk = " ".join(lines[ln - 1 : min(len(lines), ln + 2)])
        if not _BOUNDS_OP_RE.search(cond_blk):
            continue
        if not _LENGTH_HINT_RE.search(cond_blk):
            continue
        if any(re.search(rf"\b{re.escape(v)}\b", cond_blk) for v in shared_vars):
            return True
    return False


def analyze_c_function_invariants(
    source_root: str | Path,
    rel_file: str,
    crash_line: int,
    *,
    max_sibling_hazards: int = 16,
) -> FunctionRepairInvariants:
    """Parse the enclosing C/C++ function AST and compute repair invariants."""
    root = Path(source_root).resolve()
    clean_rel = str(rel_file or "").replace("\\", "/").lstrip("./")
    path = (root / clean_rel).resolve()
    if not path.is_relative_to(root) or not path.is_file():
        return FunctionRepairInvariants(
            file=clean_rel,
            function_name="",
            start_line=0,
            end_line=0,
            crash_line=int(crash_line or 0),
            error="source_file_not_found",
        )
    suffix = path.suffix.lower()
    lang = "cpp" if suffix in {".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx"} else "c"
    parser = _ts_parser(lang) or _ts_parser("cpp") or _ts_parser("c")
    if parser is None:
        return FunctionRepairInvariants(
            file=clean_rel,
            function_name="",
            start_line=0,
            end_line=0,
            crash_line=int(crash_line or 0),
            error="tree_sitter_unavailable",
        )

    raw_bytes = path.read_bytes()
    text = raw_bytes.decode("utf-8", errors="replace")
    lines = text.splitlines()
    target_ln = max(1, int(crash_line or 1))

    keep = _ts_keepalive()
    keep.clear()
    try:
        tree = parser.parse(raw_bytes)
        keep.append(tree)
        root_node = tree.root_node
        keep.append(root_node)

        # Locate innermost function_definition spanning target_ln.
        enclosing: Any = None
        enclosing_span = 10**9
        stack = [root_node]
        while stack:
            node = stack.pop()
            if node is None:
                continue
            s_ln = node.start_point[0] + 1
            e_ln = node.end_point[0] + 1
            if s_ln > target_ln or e_ln < target_ln:
                continue
            if node.type == "function_definition":
                span = e_ln - s_ln
                if span <= enclosing_span:
                    enclosing = node
                    enclosing_span = span
            for child in getattr(node, "children", ()) or ():
                stack.append(child)

        if enclosing is None:
            return FunctionRepairInvariants(
                file=clean_rel,
                function_name="",
                start_line=0,
                end_line=0,
                crash_line=target_ln,
                error="enclosing_function_not_found",
            )

        fn_name = _function_name_from_node(enclosing, raw_bytes)
        fn_start = enclosing.start_point[0] + 1
        fn_end = enclosing.end_point[0] + 1

        # 1. Extract crash-line pointer/index/offset variables.
        crash_win = "\n".join(lines[max(0, target_ln - 2) : min(len(lines), target_ln + 1)])
        crash_vars_list = [
            v for v in _extract_idents(crash_win)
            if v != fn_name and not v.isupper()
        ]
        crash_var_set = set(crash_vars_list)

        # 2. Walk entire enclosing function AST for accesses, allocations, frees, returns, labels.
        access_sites: list[tuple[int, str, str, list[str]]] = []
        allocations: list[AllocationSite] = []
        freed_vars: dict[str, list[int]] = {}
        returns: list[tuple[int, str]] = []
        cleanup_labels: list[str] = []

        ast_stack = [enclosing]
        while ast_stack:
            node = ast_stack.pop()
            if node is None:
                continue
            ntype = node.type
            ln = node.start_point[0] + 1

            if ntype == "subscript_expression":
                expr = " ".join(_ts_text(node, raw_bytes).split())[:110]
                idents = _extract_idents(expr)
                access_sites.append((ln, "subscript", expr, idents))
            elif ntype == "pointer_expression":
                txt = _ts_text(node, raw_bytes)
                if txt.lstrip().startswith("*") and ("+" in txt or "-" in txt):
                    expr = " ".join(txt.split())[:110]
                    access_sites.append((ln, "pointer_arith", expr, _extract_idents(expr)))
            elif ntype == "binary_expression":
                op_node = node.child_by_field_name("operator")
                op_txt = _ts_text(op_node, raw_bytes).strip() if op_node is not None else ""
                if op_txt in {"+", "-"}:
                    txt = " ".join(_ts_text(node, raw_bytes).split())
                    if len(txt) <= 110 and re.search(
                        r"\b(?:packet|buf|buffer|data|ptr|src|dst|p|endp|str|base|frame|payload|input)\b",
                        txt,
                        re.IGNORECASE,
                    ):
                        access_sites.append((ln, "pointer_arith", txt, _extract_idents(txt)))
            elif ntype == "call_expression":
                fn_node = node.child_by_field_name("function")
                callee = _ts_text(fn_node, raw_bytes).strip().split("->")[-1].split(".")[-1] if fn_node else ""
                expr = " ".join(_ts_text(node, raw_bytes).split())[:110]
                if callee in _MEM_COPY_FUNCS:
                    access_sites.append((ln, "mem_copy", expr, _extract_idents(expr)))
                elif callee and _FREE_FUNC_RE.search(callee):
                    args_node = node.child_by_field_name("arguments")
                    args_txt = _ts_text(args_node, raw_bytes) if args_node else ""
                    for v in _extract_idents(args_txt):
                        freed_vars.setdefault(v, []).append(ln)
            elif ntype in {"assignment_expression", "init_declarator"}:
                txt = _ts_text(node, raw_bytes)
                if "=" in txt and "(" in txt:
                    lhs, rhs = txt.split("=", 1)
                    cm = re.search(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(", rhs)
                    if cm and _ALLOC_FUNC_RE.search(cm.group(1)):
                        lhs_idents = _extract_idents(lhs)
                        if lhs_idents:
                            allocations.append(AllocationSite(
                                line=ln,
                                var_name=lhs_idents[-1],
                                allocator=cm.group(1),
                            ))
            elif ntype == "return_statement":
                stmt = " ".join(_ts_text(node, raw_bytes).split())[:90]
                returns.append((ln, stmt))
            elif ntype == "labeled_statement":
                lbl_node = node.child_by_field_name("label")
                lbl = _ts_text(lbl_node, raw_bytes).strip() if lbl_node else ""
                if lbl and re.search(r"clean|err|fail|out|exit|free|done|end", lbl, re.I):
                    if lbl not in cleanup_labels:
                        cleanup_labels.append(lbl)

            for child in reversed(getattr(node, "children", ()) or ()):
                ast_stack.append(child)

        # Refine crash_var_set using AST access sites near target_ln if available.
        on_crash_line_vars = [
            v
            for ln, _k, _e, idents in access_sites
            if abs(ln - target_ln) <= 3
            for v in idents
            if v != fn_name
        ]
        if on_crash_line_vars:
            crash_vars_list = list(dict.fromkeys(on_crash_line_vars))
            crash_var_set = set(crash_vars_list)

        # Build deduplicated sibling bounds hazards (prioritizing unguarded downstream sites).
        hazards: list[SiblingBoundsHazard] = []
        seen_site: set[tuple[int, str]] = set()
        for ln, kind, expr, idents in access_sites:
            if abs(ln - target_ln) <= 1:
                continue
            shared = tuple(dict.fromkeys(v for v in idents if v in crash_var_set))
            if not shared:
                continue
            key = (ln, kind)
            if key in seen_site:
                continue
            seen_site.add(key)
            guarded = _has_local_bounds_guard(lines, ln, shared, fn_start)
            hazards.append(SiblingBoundsHazard(
                line=ln,
                kind=kind,
                expression=expr,
                shared_vars=shared,
                locally_guarded=guarded,
                position="downstream" if ln > target_ln else "upstream",
            ))
        hazards.sort(
            key=lambda h: (
                h.locally_guarded,             # unguarded first
                h.position != "downstream",    # downstream after crash line first
                -len(h.shared_vars),
                abs(h.line - target_ln),
                h.line,
            )
        )

        # Build early-return leak hazards for allocations live at each return.
        early_returns: list[EarlyReturnHazard] = []
        seen_ret_lines: set[int] = set()
        for ret_ln, stmt in sorted(returns):
            if ret_ln in seen_ret_lines:
                continue
            seen_ret_lines.add(ret_ln)
            live_leaks: list[str] = []
            for alloc in allocations:
                if alloc.line >= ret_ln:
                    continue
                # Variable is returned to caller -> ownership transferred, not leaked.
                if re.search(rf"\breturn\b.*\b{re.escape(alloc.var_name)}\b", stmt):
                    continue
                # Check if freed shortly before this return (within 8 lines).
                free_lns = freed_vars.get(alloc.var_name, [])
                if any(alloc.line < fln <= ret_ln and (ret_ln - fln) <= 8 for fln in free_lns):
                    continue
                # Flag if freed later in the function OR allocated via raw malloc/calloc/realloc
                # and returned early well before the end of the function without local cleanup.
                is_raw_heap_alloc = bool(re.search(r"malloc|calloc|realloc|strdup", alloc.allocator, re.I))
                if any(fln > ret_ln for fln in free_lns) or (is_raw_heap_alloc and ret_ln < fn_end - 8):
                    if alloc.var_name not in live_leaks:
                        live_leaks.append(alloc.var_name)
            if live_leaks:
                early_returns.append(EarlyReturnHazard(
                    line=ret_ln,
                    statement=stmt,
                    potentially_leaked_vars=tuple(live_leaks[:6]),
                ))

        return FunctionRepairInvariants(
            file=clean_rel,
            function_name=fn_name,
            start_line=fn_start,
            end_line=fn_end,
            crash_line=target_ln,
            crash_vars=tuple(crash_vars_list[:10]),
            sibling_hazards=tuple(hazards[:max_sibling_hazards]),
            allocations=tuple(allocations[:12]),
            cleanup_labels=tuple(cleanup_labels[:6]),
            early_return_hazards=tuple(early_returns[:12]),
        )
    except Exception as exc:  # noqa: BLE001
        return FunctionRepairInvariants(
            file=clean_rel,
            function_name="",
            start_line=0,
            end_line=0,
            crash_line=target_ln,
            error=f"{type(exc).__name__}: {exc}",
        )
    finally:
        keep.clear()


def format_repair_invariants_brief(
    inv: FunctionRepairInvariants,
    *,
    max_chars: int = 1600,
) -> str:
    """Format a compact AST invariant briefing for PatchInvestigationAgent Step 0."""
    if inv.error or not inv.function_name:
        return ""
    lines: list[str] = [
        f"[AST STRUCTURAL REPAIR INVARIANTS — {inv.file}:{inv.function_name} "
        f"(L{inv.start_line}-L{inv.end_line}, crash@L{inv.crash_line})]",
    ]
    if inv.crash_vars:
        lines.append("Crash-line buffer/offset vars: " + ", ".join(inv.crash_vars[:8]))
    unguarded = [h for h in inv.sibling_hazards if not h.locally_guarded]
    if unguarded:
        lines.append(
            f"UNGUARDED SIBLING ACCESSES IN SAME FUNCTION ({len(unguarded)} sites — "
            "audit and guard ALL related offsets in one cohesive fix, not just the crash line):"
        )
        for h in unguarded[:8]:
            lines.append(
                f"  - L{h.line} ({h.position}, {h.kind}, vars={','.join(h.shared_vars[:3])}): "
                f"{h.expression}"
            )
    if inv.allocations and (inv.early_return_hazards or inv.cleanup_labels):
        alloc_desc = ", ".join(
            f"{a.var_name}@L{a.line}({a.allocator})" for a in inv.allocations[:6]
        )
        lines.append(f"Function-owned allocations: {alloc_desc}")
        if inv.cleanup_labels:
            lines.append(
                "Cleanup goto labels available: " + ", ".join(inv.cleanup_labels)
                + " (prefer goto cleanup over raw early return so LSan stays clean)"
            )
        if inv.early_return_hazards:
            lines.append("Early-return leak risks (allocations still live at return):")
            for er in inv.early_return_hazards[:6]:
                lines.append(
                    f"  - L{er.line} `{er.statement}` leaves live: "
                    + ", ".join(er.potentially_leaked_vars)
                )
    if len(lines) <= 2:
        return ""
    out = "\n".join(lines)
    if len(out) > max_chars:
        out = out[: max_chars - 30].rstrip() + "\n...[AST invariants truncated]"
    return out + "\n"
