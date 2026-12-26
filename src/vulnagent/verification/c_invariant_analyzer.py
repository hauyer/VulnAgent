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
    "BorrowedFieldHazard",
    "EarlyReturnHazard",
    "FunctionRepairInvariants",
    "PointerAliasHazard",
    "ShallowCopyHazard",
    "SiblingBoundsHazard",
    "UAFLifecycleInvariants",
    "analyze_c_function_invariants",
    "analyze_c_uaf_lifecycle",
    "format_repair_invariants_brief",
    "format_uaf_lifecycle_brief",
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
class PointerAliasHazard:
    """Dereference of a local pointer alias derived from the crashing buffer/offset."""

    line: int
    alias_var: str
    cast_type: str
    assign_line: int
    expression: str
    shared_vars: tuple[str, ...]
    locally_guarded: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "line": self.line,
            "alias_var": self.alias_var,
            "cast_type": self.cast_type,
            "assign_line": self.assign_line,
            "expression": self.expression,
            "shared_vars": list(self.shared_vars),
            "locally_guarded": self.locally_guarded,
        }


@dataclass(frozen=True, slots=True)
class ShallowCopyHazard:
    """Shallow struct copy (memcpy / struct assign) with un-nullified owned fields."""

    file: str
    line: int
    dst_var: str
    src_var: str
    nullified_fields: tuple[str, ...]
    unnullified_freed_fields: tuple[str, ...]
    in_loop: bool
    loop_reentry_guard: str = ""
    enqueue_branch_guard: str = ""
    width_narrowing_progress: tuple[str, ...] = ()
    dispatch_calls: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "file": self.file,
            "line": self.line,
            "dst_var": self.dst_var,
            "src_var": self.src_var,
            "nullified_fields": list(self.nullified_fields),
            "unnullified_freed_fields": list(self.unnullified_freed_fields),
            "in_loop": self.in_loop,
            "loop_reentry_guard": self.loop_reentry_guard,
            "enqueue_branch_guard": self.enqueue_branch_guard,
            "width_narrowing_progress": list(self.width_narrowing_progress),
            "dispatch_calls": list(self.dispatch_calls),
        }


@dataclass(frozen=True, slots=True)
class BorrowedFieldHazard:
    """Borrowed struct-field handle passed un-pinned across a re-entrant free."""

    freed_site: str
    freed_expr: str
    field_name: str
    borrow_caller_site: str
    borrow_call_stmt: str
    use_callee_site: str
    borrowed_param: str = ""
    intervening_calls: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "freed_site": self.freed_site,
            "freed_expr": self.freed_expr,
            "field_name": self.field_name,
            "borrow_caller_site": self.borrow_caller_site,
            "borrow_call_stmt": self.borrow_call_stmt,
            "use_callee_site": self.use_callee_site,
            "borrowed_param": self.borrowed_param,
            "intervening_calls": list(self.intervening_calls),
        }


@dataclass(frozen=True, slots=True)
class UAFLifecycleInvariants:
    """3-stack (use / freed_by / allocated_by) AST ownership & alias summary."""

    causal_class: str
    use_site: str = ""
    alloc_site: str = ""
    alloc_target: str = ""
    free_site: str = ""
    free_function: str = ""
    freed_fields: tuple[str, ...] = ()
    null_mismatch_bugs: tuple[str, ...] = ()
    shallow_copies: tuple[ShallowCopyHazard, ...] = ()
    borrowed_fields: tuple[BorrowedFieldHazard, ...] = ()
    free_callers: tuple[str, ...] = ()
    error: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema": "c-uaf-lifecycle/2",
            "causal_class": self.causal_class,
            "use_site": self.use_site,
            "alloc_site": self.alloc_site,
            "alloc_target": self.alloc_target,
            "free_site": self.free_site,
            "free_function": self.free_function,
            "freed_fields": list(self.freed_fields),
            "null_mismatch_bugs": list(self.null_mismatch_bugs),
            "shallow_copies": [s.as_dict() for s in self.shallow_copies],
            "borrowed_fields": [b.as_dict() for b in self.borrowed_fields],
            "free_callers": list(self.free_callers),
            "error": self.error,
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
    alias_hazards: tuple[PointerAliasHazard, ...] = ()
    allocations: tuple[AllocationSite, ...] = ()
    cleanup_labels: tuple[str, ...] = ()
    early_return_hazards: tuple[EarlyReturnHazard, ...] = ()
    error: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema": "c-invariant-repair/2",
            "file": self.file,
            "function_name": self.function_name,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "crash_line": self.crash_line,
            "crash_vars": list(self.crash_vars),
            "sibling_hazards": [h.as_dict() for h in self.sibling_hazards],
            "alias_hazards": [a.as_dict() for a in self.alias_hazards],
            "unguarded_sibling_count": sum(
                1 for h in self.sibling_hazards if not h.locally_guarded
            ),
            "unguarded_alias_count": sum(
                1 for a in self.alias_hazards if not a.locally_guarded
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

        # 2. Walk entire enclosing function AST for accesses, aliases, allocations, frees, returns, labels.
        access_sites: list[tuple[int, str, str, list[str]]] = []
        alias_assigns: list[tuple[int, str, str, list[str]]] = []
        field_derefs: list[tuple[int, str, str]] = []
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
            elif ntype == "field_expression":
                txt = " ".join(_ts_text(node, raw_bytes).split())
                if "->" in txt and len(txt) <= 100:
                    base_var = txt.split("->", 1)[0].strip().lstrip("*(&")
                    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", base_var):
                        field_derefs.append((ln, base_var, txt))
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
                if "=" in txt and not txt.lstrip().startswith("=="):
                    lhs, rhs = txt.split("=", 1)
                    if "(" in rhs:
                        cm = re.search(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(", rhs)
                        if cm and _ALLOC_FUNC_RE.search(cm.group(1)):
                            lhs_idents = _extract_idents(lhs)
                            if lhs_idents:
                                allocations.append(AllocationSite(
                                    line=ln,
                                    var_name=lhs_idents[-1],
                                    allocator=cm.group(1),
                                ))
                    # Detect pointer alias derived from a buffer subscript or pointer arithmetic:
                    # e.g. `iph = (struct ndpi_iphdr *) &packet[ip_offset]` or `p = buf + off`.
                    if ("[" in rhs or "+" in rhs) and len(rhs) <= 140:
                        lhs_tokens = [
                            t for t in re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", _strip_c_comments(lhs))
                            if t not in _C_STOPWORDS and not t.isdigit()
                        ]
                        if lhs_tokens:
                            alias_var = lhs_tokens[-1]
                            cast_m = re.search(
                                r"\(\s*((?:const\s+)?(?:struct\s+)?[A-Za-z_][A-Za-z0-9_]*\s*\*)\s*\)",
                                rhs,
                            )
                            cast_type = " ".join(cast_m.group(1).split()) if cast_m else ""
                            rhs_clean = re.sub(
                                r"\(\s*(?:const\s+)?(?:struct\s+)?[A-Za-z_][A-Za-z0-9_]*\s*\*\s*\)",
                                " ",
                                rhs,
                            )
                            rhs_idents = _extract_idents(rhs_clean)
                            if rhs_idents:
                                alias_assigns.append((ln, alias_var, cast_type, rhs_idents))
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

        # Build pointer-alias dereference hazards: if `alias = (struct T *)&packet[ip_offset]`,
        # every subsequent dereference `alias->field` requires `ip_offset + sizeof(struct T) <= len`.
        alias_defs: dict[str, list[tuple[int, str, tuple[str, ...]]]] = {}
        for assign_ln, alias_var, cast_type, rhs_idents in alias_assigns:
            shared = tuple(dict.fromkeys(v for v in rhs_idents if v in crash_var_set))
            if not shared:
                continue
            alias_defs.setdefault(alias_var, []).append((assign_ln, cast_type, shared))
        for defs in alias_defs.values():
            defs.sort(key=lambda item: item[0])

        alias_hazards: list[PointerAliasHazard] = []
        seen_alias_block: set[tuple[str, int]] = set()
        for deref_ln, base_var, deref_expr in sorted(field_derefs):
            defs = alias_defs.get(base_var)
            if not defs:
                continue
            # Match latest assignment of `base_var` at or before `deref_ln`.
            active = None
            for cand in defs:
                if cand[0] <= deref_ln:
                    active = cand
                else:
                    break
            if active is None:
                continue
            assign_ln, cast_type, shared = active
            # Group dense consecutive derefs of the same alias within 6 lines into 1 hazard per block.
            block_key = (base_var, deref_ln // 8)
            if block_key in seen_alias_block:
                continue
            seen_alias_block.add(block_key)
            # A struct-cast pointer dereference is only considered locally guarded if a
            # nearby if-condition checks bounds WITH size/sizeof or arithmetic offset
            # (not a bare `caplen >= ip_offset` that still allows 0-byte struct read!).
            lo = max(fn_start, deref_ln - 8)
            guarded = False
            for gln in range(deref_ln, lo - 1, -1):
                gtxt = lines[gln - 1]
                if not re.search(r"\bif\s*\(", gtxt):
                    continue
                # Extract only the `if (...)` condition (up to 3 lines), stopping at `{`
                # so body statements like `h->flags` cannot match `-` or unrelated tokens.
                raw_cond = " ".join(lines[gln - 1 : min(len(lines), gln + 2)])
                cond_blk = raw_cond.split("{", 1)[0]
                if not (_BOUNDS_OP_RE.search(cond_blk) and _LENGTH_HINT_RE.search(cond_blk)):
                    continue
                if any(re.search(rf"\b{re.escape(v)}\b", cond_blk) for v in (*shared, base_var)):
                    cond_no_arrow = cond_blk.replace("->", " ")
                    if not cast_type or ("sizeof" in cond_no_arrow or "+" in cond_no_arrow or "-" in cond_no_arrow):
                        guarded = True
                        break
            alias_hazards.append(PointerAliasHazard(
                line=deref_ln,
                alias_var=base_var,
                cast_type=cast_type,
                assign_line=assign_ln,
                expression=deref_expr,
                shared_vars=shared,
                locally_guarded=guarded,
            ))
        alias_hazards.sort(
            key=lambda h: (
                h.locally_guarded,
                h.line < target_ln,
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
            alias_hazards=tuple(alias_hazards[:16]),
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
    max_chars: int = 2100,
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
    unguarded_alias = [a for a in inv.alias_hazards if not a.locally_guarded]
    if unguarded_alias:
        lines.append(
            f"POINTER-ALIAS DEREFERENCES OF CRASH BUFFER ({len(unguarded_alias)} unguarded blocks — "
            "each cast pointer deref requires offset + sizeof(*alias) <= length; guard ALL branches in ONE cohesive patch):"
        )
        for a in unguarded_alias[:8]:
            t_note = f" type={a.cast_type}" if a.cast_type else ""
            lines.append(
                f"  - L{a.line}: `{a.expression}` (alias `{a.alias_var}` assigned@L{a.assign_line}{t_note} from {','.join(a.shared_vars[:3])})"
            )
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


def _strip_container_src_prefix(raw_file: str) -> str:
    rel = str(raw_file or "").replace("\\", "/")
    if rel.startswith("/src/"):
        parts = rel[5:].split("/", 1)
        rel = parts[1] if len(parts) == 2 else parts[0]
    return rel.lstrip("/")


_ALLOCATOR_WRAPPER_RE = re.compile(
    r"^(?:_+)?(?:__interceptor_)?(?:free|malloc|calloc|realloc|"
    r"js_free(?:_rt|value(?:rt)?)?|free_object|free_gc_object|free_zero_refcount|"
    r"__js_freevalue(?:rt)?|xfree|av_free|xmlfree|luam_free_?|py_decref|"
    r"operator\s+(?:new|delete))$",
    re.IGNORECASE,
)
_SEMANTIC_FREE_CALL_RE = re.compile(
    r"\b[A-Za-z_][A-Za-z0-9_]*(?:free|unref|release|destroy|delete|decref)[A-Za-z0-9_]*\s*\(([^;]{1,160})\)",
    re.IGNORECASE,
)


def _is_allocator_wrapper(func_name: str) -> bool:
    name = str(func_name or "").strip()
    if not name:
        return False
    return bool(_ALLOCATOR_WRAPPER_RE.match(name))


def _project_frames(
    frames: Sequence[dict[str, Any]],
    root: Path,
    *,
    skip_allocator_wrappers: bool = False,
) -> list[tuple[str, int, str]]:
    out: list[tuple[str, int, str]] = []
    for fr in frames or ():
        raw_f = str(fr.get("file") or "")
        fn = str(fr.get("function") or "")
        ln = int(fr.get("line") or 0)
        if not raw_f or ln <= 0 or "llvm-project" in raw_f or "/lib/" in raw_f:
            continue
        if skip_allocator_wrappers and _is_allocator_wrapper(fn):
            continue
        rel = _strip_container_src_prefix(raw_f)
        if (root / rel).is_file():
            out.append((rel, ln, fn))
    return out


def _first_project_frame(
    frames: Sequence[dict[str, Any]],
    root: Path,
    *,
    skip_wrappers: frozenset[str] = frozenset({
        "free", "malloc", "calloc", "realloc", "operator delete", "operator new",
        "__interceptor_free", "__interceptor_malloc",
    }),
) -> tuple[str, int, str] | None:
    for fr in frames or ():
        raw_f = str(fr.get("file") or "")
        fn = str(fr.get("function") or "")
        ln = int(fr.get("line") or 0)
        if not raw_f or ln <= 0 or "llvm-project" in raw_f:
            continue
        if fn.lower() in skip_wrappers:
            continue
        rel = _strip_container_src_prefix(raw_f)
        if (root / rel).is_file():
            return rel, ln, fn
    return None


def _extract_c_param_at_index(
    lines: Sequence[str],
    func_start: int,
    arg_index: int,
) -> str:
    """Return the C parameter name at 0-based ``arg_index`` from a function header."""
    if func_start <= 0 or arg_index < 0:
        return ""
    header = " ".join(
        s.strip() for s in lines[max(0, func_start - 1) : min(len(lines), func_start + 5)]
    )
    open_p = header.find("(")
    if open_p < 0:
        return ""
    close_p = header.find(")", open_p + 1)
    if close_p < 0:
        return ""
    params = [p.strip() for p in header[open_p + 1 : close_p].split(",") if p.strip()]
    if arg_index >= len(params):
        return ""
    tokens = [
        t for t in re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", params[arg_index])
        if t not in _C_STOPWORDS
    ]
    return tokens[-1] if tokens else ""


def _detect_borrowed_field_uaf(
    root: Path,
    crash_proj: Sequence[tuple[str, int, str]],
    free_proj_semantic: Sequence[tuple[str, int, str]],
) -> list[BorrowedFieldHazard]:
    """Detect borrowed struct-field handles freed re-entrantly while a callee uses them.

    Pattern (target-agnostic):
    1. Semantic ``freed_by`` frame calls a free/unref/release wrapper on a struct slot
       (e.g. ``JS_FreeValue(ctx, rt->current_exception)`` -> slot ``current_exception``).
    2. A caller frame in ``crash_frames`` passes ``...->current_exception`` directly
       as an argument into an inner use-stack callee without pinning/duplicating it.
    3. Between callee entry and the crashing call/deref line, the callee invokes
       intervening helper(s) (e.g. string/buffer allocation) that can re-entrantly
       trigger the free on that slot, leaving the callee's parameter dangling.
    """
    if not crash_proj or not free_proj_semantic:
        return []

    file_lines_cache: dict[str, list[str]] = {}

    def _lines_for(rel: str) -> list[str]:
        cached = file_lines_cache.get(rel)
        if cached is None:
            try:
                cached = (root / rel).read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                cached = []
            file_lines_cache[rel] = cached
        return cached

    # 1. Extract semantic freed struct-field slots from non-allocator freed_by frames.
    freed_slots: list[tuple[str, str, str]] = []  # (site, expr, field_name)
    seen_fields: set[str] = set()
    for rel, ln, fn in free_proj_semantic[:4]:
        flines = _lines_for(rel)
        if not flines:
            continue
        win = " ".join(
            s.strip() for s in flines[max(0, ln - 2) : min(len(flines), ln + 3)]
        )
        for cm in _SEMANTIC_FREE_CALL_RE.finditer(win):
            args_str = cm.group(1)
            for fm in re.finditer(r"([A-Za-z_][A-Za-z0-9_]*(?:->|\.)([A-Za-z_][A-Za-z0-9_]{3,}))", args_str):
                expr, fld = fm.group(1), fm.group(2)
                if fld not in seen_fields:
                    seen_fields.add(fld)
                    freed_slots.append((f"{rel}:{ln} ({fn})", expr, fld))
    if not freed_slots:
        return []

    # 2. Scan caller frames in crash_frames for an un-pinned pass of `->field` to a callee frame.
    hazards: list[BorrowedFieldHazard] = []
    seen_hazards: set[tuple[str, str, str]] = set()
    for caller_idx in range(1, min(len(crash_proj), 9)):
        c_rel, c_ln, c_fn = crash_proj[caller_idx]
        clines = _lines_for(c_rel)
        if not clines:
            continue
        # Search within the enclosing caller function (or +-18 lines around c_ln)
        # because ASan lines may point to the closing line or adjacent statement.
        lo = max(1, c_ln - 18)
        hi = min(len(clines), c_ln + 8)
        caller_block = "\n".join(clines[lo - 1 : hi])
        for callee_idx in range(caller_idx - 1, max(-1, caller_idx - 3), -1):
            t_rel, t_ln, t_fn = crash_proj[callee_idx]
            if not t_fn:
                continue
            call_re = re.compile(rf"\b{re.escape(t_fn)}\s*\(([^;]{{1,260}})\)")
            for m in call_re.finditer(caller_block):
                call_stmt = " ".join(m.group(0).split())[:180]
                args_raw = [a.strip() for a in m.group(1).split(",")]
                for freed_site, freed_expr, fld in freed_slots:
                    arg_hit_idx = -1
                    for a_i, arg_txt in enumerate(args_raw):
                        if re.search(rf"(?:->|\.){re.escape(fld)}\b", arg_txt):
                            # Ignore if caller explicitly pinned/duplicated ownership in-place.
                            if re.search(r"\b\w*(?:dup|ref|retain|inc_?ref|clone)\w*\s*\(", arg_txt, re.I):
                                continue
                            arg_hit_idx = a_i
                            break
                    if arg_hit_idx < 0:
                        continue
                    hkey = (fld, f"{c_rel}:{c_fn}", f"{t_rel}:{t_fn}")
                    if hkey in seen_hazards:
                        continue
                    seen_hazards.add(hkey)

                    # Find callee parameter name and intervening calls before t_ln.
                    tlines = _lines_for(t_rel)
                    inv_callee = analyze_c_function_invariants(root, t_rel, t_ln)
                    fn_start = inv_callee.start_line if (not inv_callee.error and inv_callee.start_line > 0) else max(1, t_ln - 25)
                    param_name = _extract_c_param_at_index(tlines, fn_start, arg_hit_idx)
                    intervening: list[str] = []
                    for iln in range(fn_start + 1, min(len(tlines), t_ln)):
                        itxt = tlines[iln - 1]
                        if re.match(r"^\s*(?://|/\*|\*)", itxt):
                            continue
                        for icm in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]{2,})\s*\(", itxt):
                            cname = icm.group(1)
                            if cname in _C_STOPWORDS or cname in {"unlikely", "likely", "sizeof"}:
                                continue
                            entry = f"L{iln}: {cname}()"
                            if entry not in intervening:
                                intervening.append(entry)
                            if len(intervening) >= 5:
                                break
                        if len(intervening) >= 5:
                            break
                    call_line = lo + caller_block[: m.start()].count("\n")
                    hazards.append(BorrowedFieldHazard(
                        freed_site=freed_site,
                        freed_expr=freed_expr,
                        field_name=fld,
                        borrow_caller_site=f"{c_rel}:{call_line} ({c_fn})",
                        borrow_call_stmt=call_stmt,
                        use_callee_site=f"{t_rel}:{t_ln} ({t_fn})",
                        borrowed_param=param_name,
                        intervening_calls=tuple(intervening[:5]),
                    ))
    return hazards[:4]


def analyze_c_uaf_lifecycle(
    source_root: str | Path,
    asan_summary: dict[str, Any],
) -> UAFLifecycleInvariants:
    """Perform 3-stack (use / freed_by / allocated_by) AST UAF ownership analysis.

    Extracts freed struct fields at ``freed_by``, post-free NULL-assignment
    mismatches, allocation target at ``allocated_by``, shallow ``memcpy`` struct
    copies leaving freed fields un-nullified on the source struct, and all
    in-file callers of the freeing function (0 LLM tokens, target-agnostic).
    """
    causal = str(asan_summary.get("causal_class") or "")
    if causal not in {"cross_thread_uaf", "same_thread_uaf"}:
        return UAFLifecycleInvariants(causal_class=causal, error="not_uaf")
    root = Path(source_root).resolve()
    if not root.is_dir():
        return UAFLifecycleInvariants(causal_class=causal, error="source_root_missing")

    crash_proj = _project_frames(asan_summary.get("crash_frames") or (), root)
    free_proj_semantic = _project_frames(
        asan_summary.get("freed_by") or (), root, skip_allocator_wrappers=True
    )
    use_f = crash_proj[0] if crash_proj else _first_project_frame(asan_summary.get("crash_frames") or (), root)
    free_f = (
        free_proj_semantic[0]
        if free_proj_semantic
        else _first_project_frame(asan_summary.get("freed_by") or (), root)
    )
    alloc_f = _first_project_frame(asan_summary.get("previously_allocated_by") or (), root)

    borrowed_fields = _detect_borrowed_field_uaf(root, crash_proj, free_proj_semantic)

    use_site = f"{use_f[0]}:{use_f[1]} ({use_f[2]})" if use_f else ""
    free_site = f"{free_f[0]}:{free_f[1]} ({free_f[2]})" if free_f else ""
    alloc_site = f"{alloc_f[0]}:{alloc_f[1]} ({alloc_f[2]})" if alloc_f else ""
    free_func = free_f[2] if free_f else ""

    # 1. Extract allocation target expression at allocated_by line.
    alloc_target = ""
    if alloc_f is not None:
        alines = (root / alloc_f[0]).read_text(encoding="utf-8", errors="replace").splitlines()
        if 1 <= alloc_f[1] <= len(alines):
            aline = alines[alloc_f[1] - 1]
            if "=" in aline:
                alloc_target = aline.split("=", 1)[0].strip()[:80]

    # 2. Inspect enclosing freed_by function for ALL freed fields & NULL-assignment mismatches.
    freed_fields: list[str] = []
    null_mismatches: list[str] = []
    if free_f is not None:
        fpath = root / free_f[0]
        flines = fpath.read_text(encoding="utf-8", errors="replace").splitlines()
        # Use Tree-sitter if available to find exact function bounds; fallback to +-45 lines.
        fn_lo = max(1, free_f[1] - 25)
        fn_hi = min(len(flines), free_f[1] + 45)
        inv_free = analyze_c_function_invariants(root, free_f[0], free_f[1])
        if not inv_free.error and inv_free.start_line > 0:
            fn_lo, fn_hi = inv_free.start_line, inv_free.end_line
        for idx in range(fn_lo, min(len(flines), fn_hi) + 1):
            line_txt = flines[idx - 1]
            fm = re.search(r"\bfree\s*\(\s*([A-Za-z_][A-Za-z0-9_.\->]*)\s*\)", line_txt)
            if not fm:
                scm = _SEMANTIC_FREE_CALL_RE.search(line_txt)
                if scm:
                    for sm in re.finditer(r"[A-Za-z_][A-Za-z0-9_]*->([A-Za-z_][A-Za-z0-9_.]*)", scm.group(1)):
                        fld = sm.group(1)
                        if fld and fld not in freed_fields:
                            freed_fields.append(fld)
                continue
            expr = fm.group(1).strip()
            field_tail = expr.split("->", 1)[1] if "->" in expr else expr
            if field_tail and field_tail not in freed_fields:
                freed_fields.append(field_tail)
            # Check same line (after free()) and next 2 lines for a mismatched `... = NULL;` assignment.
            if "->" in expr:
                base = expr.split("->", 1)[0].strip()
                check_spans = [(idx, line_txt[fm.end():])] + [
                    (nxt, flines[nxt - 1])
                    for nxt in range(idx + 1, min(len(flines), idx + 3) + 1)
                ]
                for nxt, seg in check_spans:
                    nm = re.search(
                        rf"\b{re.escape(base)}->([A-Za-z_][A-Za-z0-9_.]*)\s*=\s*(?:NULL|0|nullptr)\s*;",
                        seg,
                    )
                    if nm and nm.group(1) != field_tail:
                        null_mismatches.append(
                            f"{free_f[0]}:L{idx} frees `{expr}` but L{nxt} NULLs `{base}->{nm.group(1)}`"
                        )
                        break

    # 3. Scan allocating & freeing caller files for shallow `memcpy(dst, src, sizeof(...))`
    #    and check which `freed_fields` are NOT nullified on `src` after the shallow copy.
    scan_files: list[str] = []
    for item in (alloc_f, free_f, use_f):
        if item is not None and item[0] not in scan_files:
            scan_files.append(item[0])
    for fr in (asan_summary.get("freed_by") or ())[:4]:
        rel = _strip_container_src_prefix(str(fr.get("file") or ""))
        if rel and (root / rel).is_file() and rel not in scan_files:
            scan_files.append(rel)

    shallow_copies: list[ShallowCopyHazard] = []
    free_callers: list[str] = []
    memcpy_re = re.compile(
        r"\bmemcpy\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*,\s*([A-Za-z_][A-Za-z0-9_]*)\s*,\s*sizeof\s*\("
    )
    for rel in scan_files[:4]:
        slines = (root / rel).read_text(encoding="utf-8", errors="replace").splitlines()
        for idx, raw_l in enumerate(slines, start=1):
            if free_func and re.search(rf"\b{re.escape(free_func)}\s*\(", raw_l):
                if not re.match(r"^\s*(?:static\s+)?(?:void|int|char|struct)\b", raw_l):
                    if len(free_callers) < 8:
                        free_callers.append(f"{rel}:L{idx}: {raw_l.strip()[:75]}")
            mm = memcpy_re.search(raw_l)
            if not mm:
                continue
            dst_v, src_v = mm.group(1), mm.group(2)
            # Check next 25 lines for `src_v->field = NULL;`
            after_blk = "\n".join(slines[idx : min(len(slines), idx + 28)])
            nullified: list[str] = []
            for nm in re.finditer(
                rf"\b{re.escape(src_v)}->([A-Za-z_][A-Za-z0-9_.]*)\s*=\s*(?:NULL|0|nullptr)\s*;",
                after_blk,
            ):
                fld = nm.group(1)
                if fld not in nullified:
                    nullified.append(fld)
            unnullified = [f for f in freed_fields if f not in nullified]
            # Check if this shallow copy sits inside a loop (while/for within 320 lines above),
            # extract the loop's top re-allocation guard, and list nearby async dispatch/join calls.
            above_start = max(0, idx - 320)
            above_lines = slines[above_start:idx]
            memcpy_indent = len(raw_l) - len(raw_l.lstrip(" \t"))
            in_loop = False
            loop_guard = ""
            loop_header_ln = 0
            # Walk up by brace/indent nesting to find the ENCLOSING loop (never a
            # closed sibling inner `while (...)` inside an earlier branch).
            min_indent_seen = memcpy_indent
            for rev_i in range(len(above_lines) - 1, -1, -1):
                cand_l = above_lines[rev_i]
                stripped = cand_l.strip()
                if not stripped or stripped.startswith("//") or stripped.startswith("#"):
                    continue
                cand_indent = len(cand_l) - len(cand_l.lstrip(" \t"))
                if cand_indent < min_indent_seen:
                    min_indent_seen = cand_indent
                    if re.match(r"^\s*(?:while|for)\s*\(", cand_l):
                        in_loop = True
                        loop_header_ln = above_start + rev_i + 1
                        for fwd_i in range(rev_i + 1, min(len(above_lines), rev_i + 25)):
                            if re.search(r"\bif\s*\(", above_lines[fwd_i]):
                                gln = above_start + fwd_i + 1
                                snippet = " ".join(
                                    s.strip() for s in slines[gln - 1 : min(len(slines), gln + 2)]
                                )
                                # Trim body after opening `{` so condition-absence checks inspect
                                # ONLY the guard predicate, never statements inside the `if` body.
                                cond_only = snippet.split("{", 1)[0].strip()
                                loop_guard = f"L{gln}: {cond_only[:140]}"
                                break
                        break
            # Extract enclosing branch condition directly above memcpy(dst, src)
            enqueue_guard = ""
            for rev_i in range(max(0, idx - 16), idx):
                cand = slines[rev_i]
                if re.search(r"\b(?:else\s+)?if\s*\(", cand):
                    snippet = " ".join(
                        s.strip() for s in slines[rev_i : min(len(slines), rev_i + 2)]
                    )
                    enqueue_guard = f"L{rev_i + 1}: {snippet[:140]}"
            # Scan between loop header and memcpy for integer width-narrowing casts
            # computing a progress/count variable (e.g. `(uint32_t)(end - pos)`),
            # which can cause `src->index += step` to fall short of the re-entry guard
            # and re-enqueue the SAME shallow-copied struct with stale interior pointers.
            narrowing_hits: list[str] = []
            if in_loop and loop_header_ln > 0:
                narrow_re = re.compile(
                    r"^\s*(?:(?:const|unsigned|signed|struct)\s+)*"
                    r"(?:[A-Za-z_][A-Za-z0-9_]*\s+\*?)?"
                    r"([A-Za-z_][A-Za-z0-9_]*)\s*=\s*\(\s*"
                    r"(?:uint32_t|int32_t|unsigned\s+int|int|uint16_t|int16_t)\s*\)\s*\("
                )
                for nln in range(loop_header_ln, idx):
                    ntxt = slines[nln - 1]
                    if narrow_re.search(ntxt):
                        narrowing_hits.append(f"L{nln}: {ntxt.strip()[:120]}")
                        if len(narrowing_hits) >= 3:
                            break
            disp_calls: list[str] = []
            disp_lo = max(1, idx - 120)
            disp_hi = min(len(slines), idx + 60)
            for dln in range(disp_lo, disp_hi + 1):
                dtxt = slines[dln - 1]
                if re.search(r"\b\w*(?:enqueue|dispatch|spawn|worker_threads_\w+|pthread_create|pthread_join)\s*\(", dtxt):
                    if not re.match(r"^\s*(?:static\s+)?(?:void|int|unsigned)\s+", dtxt):
                        disp_calls.append(f"L{dln}: {dtxt.strip()[:85]}")
            nearby_blk = "\n".join(slines[max(0, idx - 35) : min(len(slines), idx + 35)])
            touches_freed_field = any(
                (f"{src_v}->{fld}" in nearby_blk or f"{dst_v}->{fld}" in nearby_blk)
                for fld in freed_fields
            )
            if nullified or (unnullified and touches_freed_field):
                shallow_copies.append(ShallowCopyHazard(
                    file=rel,
                    line=idx,
                    dst_var=dst_v,
                    src_var=src_v,
                    nullified_fields=tuple(nullified[:8]),
                    unnullified_freed_fields=tuple(unnullified[:8]),
                    in_loop=in_loop,
                    loop_reentry_guard=loop_guard,
                    enqueue_branch_guard=enqueue_guard,
                    width_narrowing_progress=tuple(narrowing_hits),
                    dispatch_calls=tuple(disp_calls[:6]),
                ))

    return UAFLifecycleInvariants(
        causal_class=causal,
        use_site=use_site,
        alloc_site=alloc_site,
        alloc_target=alloc_target,
        free_site=free_site,
        free_function=free_func,
        freed_fields=tuple(freed_fields[:10]),
        null_mismatch_bugs=tuple(null_mismatches[:4]),
        shallow_copies=tuple(shallow_copies[:4]),
        borrowed_fields=tuple(borrowed_fields[:4]),
        free_callers=tuple(free_callers[:8]),
    )


def format_uaf_lifecycle_brief(
    uaf: UAFLifecycleInvariants,
    *,
    max_chars: int = 2800,
) -> str:
    """Format the 3-stack UAF ownership/alias briefing for PatchInvestigationAgent."""
    if uaf.error:
        return ""
    lines: list[str] = [
        f"[AST 3-STACK UAF LIFECYCLE & OWNERSHIP DIFF ({uaf.causal_class})]",
    ]
    if uaf.use_site:
        lines.append(f"- Use site: {uaf.use_site}")
    if uaf.alloc_site:
        t_note = f" -> `{uaf.alloc_target}`" if uaf.alloc_target else ""
        lines.append(f"- Allocated by: {uaf.alloc_site}{t_note}")
    if uaf.free_site:
        lines.append(f"- Semantic free owner: {uaf.free_site}")
    if uaf.freed_fields:
        lines.append(f"- All fields freed by `{uaf.free_function}`: {', '.join(uaf.freed_fields)}")
    if uaf.borrowed_fields:
        lines.append(
            "- BORROWED-FIELD RE-ENTRANT FREE UAF DETECTED (ROOT CAUSE PATTERN: "
            "caller passes a mutable struct-field handle UN-PINNED into a callee that "
            "allocates/throws before dereferencing the handle!):"
        )
        for bf in uaf.borrowed_fields:
            param_note = f" (callee param `{bf.borrowed_param}`)" if bf.borrowed_param else ""
            lines.append(
                f"  * Free owner `{bf.freed_site}` frees/overwrites `{bf.freed_expr}` (slot `{bf.field_name}`)."
            )
            lines.append(
                f"  * Caller `{bf.borrow_caller_site}` passes `{bf.field_name}` un-pinned into "
                f"`{bf.use_callee_site}`{param_note}: `{bf.borrow_call_stmt}`"
            )
            if bf.intervening_calls:
                lines.append(
                    "  * Intervening calls before crash deref inside callee: "
                    + ", ".join(bf.intervening_calls)
                )
            lines.append(
                f"  * FIX INVARIANT: pin/duplicate the handle's refcount/ownership across the "
                f"callee (e.g. Dup before / Free on exit, or pass owned handle and check "
                f"allocation/exception failures before dereferencing `{bf.borrowed_param or bf.field_name}`) "
                "so re-entrant overwrite of the slot cannot free the object while in use, with zero leaks."
            )
    if uaf.null_mismatch_bugs:
        lines.append("- Post-free NULL mismatch bug(s) detected:")
        for bug in uaf.null_mismatch_bugs:
            lines.append(f"  * {bug}")
    if uaf.shallow_copies:
        lines.append(
            "- SHALLOW STRUCT COPY / OWNERSHIP HANDOFF DETECTED (check BOTH un-nullified fields "
            "AND derived interior pointers / loop-reuse invariants on the source struct!):"
        )
        for sc in uaf.shallow_copies:
            loop_tag = " [INSIDE LOOP: verify source struct cannot re-enter with stale interior pointers or old flags!]" if sc.in_loop else ""
            lines.append(
                f"  * {sc.file}:L{sc.line} memcpy({sc.dst_var}, {sc.src_var}, sizeof(...)){loop_tag}"
            )
            if sc.nullified_fields:
                lines.append(f"    nullified on `{sc.src_var}`: {', '.join(sc.nullified_fields)}")
            if sc.unnullified_freed_fields:
                lines.append(
                    f"    NOT nullified on `{sc.src_var}` (dangling alias / double-free risk): "
                    + ", ".join(sc.unnullified_freed_fields)
                )
            if sc.loop_reentry_guard:
                primary_null = sc.nullified_fields[0] if sc.nullified_fields else "buffer"
                missing_null_check = primary_null not in sc.loop_reentry_guard
                note = (
                    f" — WARNING: does NOT check `!{sc.src_var}->{primary_null}`! "
                    f"If the loop continues without entering this re-init block after "
                    f"`{sc.src_var}->{primary_null} = NULL`, a second worker receives stale "
                    f"interior pointers into the buffer already handed to the first worker!"
                    if missing_null_check
                    else f" — verify `{sc.src_var}` cannot skip re-init with stale interior pointers."
                )
                lines.append(f"    Loop re-entry guard ({sc.loop_reentry_guard}){note}")
            if sc.enqueue_branch_guard:
                primary_null = sc.nullified_fields[0] if sc.nullified_fields else ""
                enq_note = (
                    f" [does NOT guard `{sc.src_var}->{primary_null} != NULL` or prevent double-enqueue!]"
                    if primary_null and primary_null not in sc.enqueue_branch_guard
                    else ""
                )
                lines.append(f"    Enqueue branch guard ({sc.enqueue_branch_guard}){enq_note}")
            if sc.width_narrowing_progress:
                lines.append(
                    "    WIDTH-NARROWING PROGRESS CAST(S) INSIDE LOOP (check 64->32-bit truncation "
                    "causing `index += step` to fall short of loop re-entry and re-enqueue the same buffer): "
                    + " | ".join(sc.width_narrowing_progress[:2])
                )
            if sc.dispatch_calls:
                lines.append("    Nearby worker enqueue/finish calls: " + " | ".join(sc.dispatch_calls[:4]))
    if uaf.free_callers:
        lines.append(f"- Call sites of `{uaf.free_function}`:")
        for c in uaf.free_callers[:5]:
            lines.append(f"  * {c}")
    if len(lines) <= 2:
        return ""
    out = "\n".join(lines)
    if len(out) > max_chars:
        out = out[: max_chars - 30].rstrip() + "\n...[UAF lifecycle truncated]"
    return out + "\n"
