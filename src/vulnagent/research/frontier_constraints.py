"""Tree-sitter C/C++ Coverage-Frontier Branch Predicate Extractor (Phase III / Idea B).

Bridges the gap between black-box fuzzing coverage feedback (which functions
were reached vs unreached) and whitebox seed synthesis:

1. Given ``covered_functions`` and ``uncovered_functions`` from libFuzzer
   ``-print_coverage=1``, locates matching C/C++ function definitions using
   already-installed ``tree-sitter-c`` / ``tree-sitter-cpp`` grammars;
2. Walks ``if_statement`` and ``switch_statement`` AST nodes inside those
   covered functions;
3. Extracts exact branch predicates guarding either:
   - calls to ``uncovered_functions`` (``target_kind="uncovered_callee"``), or
   - high-risk memory/buffer operations (``memcpy``, ``memmove``, ``strcpy``,
     ``sprintf``, ``malloc``, ``realloc``, ``free``, array indexing —
     ``target_kind="memory_sink"``).

The resulting compact predicates are injected into whitebox seed analysis so
the LLM crafts structurally valid inputs that satisfy blocking branch conditions
instead of guessing blindly.

Architectural boundaries:
- Never imports ``benchmark``, ``verification``, ``agents``, ``core``, ``report``,
  or provider SDKs.
- Uses zero new dependencies (reuses ``ast_index._ts_parser`` + CPython 3.13
  thread-local keepalive).
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
import re
from typing import Any

from vulnagent.research.ast_index import (
    _extract_c_declarator_name,
    _ts_keepalive,
    _ts_node_text,
    _ts_parser,
)
from vulnagent.research.code_browser import is_example_path, is_test_path
from vulnagent.research.sink_catalog import DANGEROUS_SINKS

FRONTIER_CONSTRAINTS_SCHEMA = "coverage-frontier-constraints/1"

_C_EXTS = frozenset({".c", ".h"})
_CPP_EXTS = frozenset({".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx"})
_ALL_CC_EXTS = _C_EXTS | _CPP_EXTS

_MEMORY_SINK_KINDS = frozenset({"str_write", "memcpy", "alloc", "free"})
_MEMORY_SINK_FUNCS = frozenset(
    sink.name for sink in DANGEROUS_SINKS if sink.kind in _MEMORY_SINK_KINDS
)

_WS_RE = re.compile(r"\s+")
_MAX_FILE_BYTES = 512 * 1024


@dataclass(frozen=True, slots=True)
class FrontierConstraint:
    """One concrete branch predicate blocking an uncovered callee or memory op."""

    file: str
    line: int
    enclosing_function: str
    condition: str
    target_kind: str  # "uncovered_callee" | "memory_sink"
    target_name: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "file": self.file,
            "line": self.line,
            "enclosing_function": self.enclosing_function,
            "condition": self.condition,
            "target_kind": self.target_kind,
            "target_name": self.target_name,
        }


def _normalize_func_names(names: Sequence[str]) -> tuple[set[str], set[str]]:
    """Return ``(full_names, short_names)`` normalized from coverage strings."""
    full_set: set[str] = set()
    short_set: set[str] = set()
    for raw in names:
        cleaned = str(raw or "").strip().split(" ", 1)[0].split("(", 1)[0].strip()
        if not cleaned:
            continue
        full_set.add(cleaned)
        short = cleaned.rsplit("::", 1)[-1].strip()
        if short:
            short_set.add(short)
    return full_set, short_set


def _compact_condition(text: str, max_len: int = 140) -> str:
    collapsed = _WS_RE.sub(" ", text).strip()
    if len(collapsed) > max_len:
        return collapsed[: max_len - 3].rstrip() + "..."
    return collapsed


def _extract_callee_name(call_node: Any, raw: bytes) -> str:
    keep = _ts_keepalive()
    fn_node = call_node.child_by_field_name("function")
    if fn_node is None:
        return ""
    keep.append(fn_node)
    txt = _ts_node_text(fn_node, raw)
    if not txt:
        return ""
    for sep in ("::", "->", "."):
        if sep in txt:
            txt = txt.rsplit(sep, 1)[-1]
    return txt.strip()


def _find_branch_targets(
    subtree: Any,
    raw: bytes,
    uncovered_short: set[str],
) -> list[tuple[str, str]]:
    """Inspect a branch body for uncovered callees or high-risk memory ops."""
    keep = _ts_keepalive()
    uncovered_hits: list[str] = []
    sink_hits: list[str] = []
    has_subscript = False

    stack = [subtree]
    while stack:
        cur = stack.pop()
        if cur is None:
            continue
        keep.append(cur)
        t = cur.type
        if t == "call_expression":
            callee = _extract_callee_name(cur, raw)
            if callee:
                if callee in uncovered_short and callee not in uncovered_hits:
                    uncovered_hits.append(callee)
                elif callee in _MEMORY_SINK_FUNCS and callee not in sink_hits:
                    sink_hits.append(callee)
        elif t == "subscript_expression":
            has_subscript = True
        for child in reversed(cur.children):
            stack.append(child)

    results: list[tuple[str, str]] = []
    for name in uncovered_hits[:2]:
        results.append(("uncovered_callee", name))
    for name in sink_hits[:2]:
        results.append(("memory_sink", name))
    if not results and has_subscript:
        results.append(("memory_sink", "array_subscript"))
    return results


def _analyze_c_file(
    relpath: str,
    raw: bytes,
    lang: str,
    covered_full: set[str],
    covered_short: set[str],
    uncovered_short: set[str],
) -> list[FrontierConstraint]:
    parser = _ts_parser(lang)
    if parser is None:
        return []
    keep = _ts_keepalive()
    keep.clear()
    try:
        tree = parser.parse(raw)
    except Exception:
        return []
    root = tree.root_node
    keep.append(root)

    constraints: list[FrontierConstraint] = []
    seen: set[tuple[int, str, str]] = set()

    def _emit(
        line: int,
        enclosing_fn: str,
        cond_text: str,
        target_kind: str,
        target_name: str,
    ) -> None:
        cond = _compact_condition(cond_text)
        if not cond:
            return
        key = (line, target_kind, target_name)
        if key in seen:
            return
        seen.add(key)
        constraints.append(
            FrontierConstraint(
                file=relpath,
                line=line,
                enclosing_function=enclosing_fn,
                condition=cond,
                target_kind=target_kind,
                target_name=target_name,
            )
        )

    def _walk_func_body(body_node: Any, enclosing_fn: str) -> None:
        stack = [body_node]
        while stack:
            node = stack.pop()
            if node is None:
                continue
            keep.append(node)
            t = node.type
            if t == "if_statement":
                cond_node = node.child_by_field_name("condition")
                cons_node = node.child_by_field_name("consequence")
                alt_node = node.child_by_field_name("alternative")
                cond_text = _ts_node_text(cond_node, raw) if cond_node is not None else ""
                if cons_node is not None and cond_text:
                    for t_kind, t_name in _find_branch_targets(cons_node, raw, uncovered_short):
                        _emit(
                            int(node.start_point[0]) + 1,
                            enclosing_fn,
                            f"if {cond_text}",
                            t_kind,
                            t_name,
                        )
                if alt_node is not None and cond_text:
                    # Only record negated else-branch when it directly guards an uncovered callee.
                    alt_targets = [
                        pair
                        for pair in _find_branch_targets(alt_node, raw, uncovered_short)
                        if pair[0] == "uncovered_callee"
                    ]
                    for t_kind, t_name in alt_targets:
                        _emit(
                            int(alt_node.start_point[0]) + 1,
                            enclosing_fn,
                            f"else (not {cond_text})",
                            t_kind,
                            t_name,
                        )
            elif t == "switch_statement":
                cond_node = node.child_by_field_name("condition")
                sw_body = node.child_by_field_name("body")
                sw_cond = _ts_node_text(cond_node, raw) if cond_node is not None else ""
                if sw_body is not None and sw_cond:
                    for child in sw_body.children:
                        keep.append(child)
                        if child.type != "case_statement":
                            continue
                        val_node = child.child_by_field_name("value")
                        case_label = (
                            f"case {_ts_node_text(val_node, raw)}"
                            if val_node is not None
                            else "default"
                        )
                        for t_kind, t_name in _find_branch_targets(child, raw, uncovered_short):
                            _emit(
                                int(child.start_point[0]) + 1,
                                enclosing_fn,
                                f"switch {sw_cond} -> {case_label}",
                                t_kind,
                                t_name,
                            )
            for child in reversed(node.children):
                stack.append(child)

    # Walk top-level / class-level function_definition nodes.
    f_stack = [root]
    while f_stack:
        cur = f_stack.pop()
        if cur is None:
            continue
        keep.append(cur)
        if cur.type == "function_definition":
            decl = cur.child_by_field_name("declarator")
            body = cur.child_by_field_name("body")
            if decl is not None and body is not None:
                parent_cls, fn_name = _extract_c_declarator_name(decl, raw)
                full_name = f"{parent_cls}::{fn_name}" if parent_cls else fn_name
                if fn_name and (fn_name in covered_short or full_name in covered_full):
                    _walk_func_body(body, full_name)
            continue
        for child in reversed(cur.children):
            f_stack.append(child)

    keep.clear()
    return constraints


def extract_coverage_frontier_constraints(
    source_root: str | Path,
    *,
    covered_functions: Sequence[str],
    uncovered_functions: Sequence[str] = (),
    max_constraints: int = 12,
    max_files_scanned: int = 300,
) -> list[FrontierConstraint]:
    """Extract C/C++ branch predicates inside ``covered_functions`` guarding frontier targets."""
    covered_full, covered_short = _normalize_func_names(covered_functions)
    _, uncovered_short = _normalize_func_names(uncovered_functions)
    if not covered_short:
        return []

    root = Path(source_root).resolve()
    if not root.is_dir():
        return []

    found: list[FrontierConstraint] = []
    scanned = 0
    for path in sorted(root.rglob("*")):
        if scanned >= max_files_scanned:
            break
        if not path.is_file():
            continue
        ext = path.suffix.lower()
        if ext not in _ALL_CC_EXTS:
            continue
        try:
            rel = path.relative_to(root).as_posix()
        except ValueError:
            continue
        if is_test_path(rel) or is_example_path(rel):
            continue
        try:
            if path.stat().st_size > _MAX_FILE_BYTES:
                continue
            raw = path.read_bytes()
        except OSError:
            continue
        scanned += 1

        # Fast byte pre-filter before running Tree-sitter.
        try:
            text_ascii = raw.decode("utf-8", errors="ignore")
        except Exception:
            continue
        if not any(fn in text_ascii for fn in covered_short):
            continue

        lang = "c" if ext in _C_EXTS else "cpp"
        found.extend(
            _analyze_c_file(
                rel, raw, lang, covered_full, covered_short, uncovered_short,
            )
        )

    # Prioritize uncovered-callee frontier branches ahead of generic memory sinks.
    found.sort(
        key=lambda c: (
            0 if c.target_kind == "uncovered_callee" else 1,
            c.file,
            c.line,
            c.target_name,
        )
    )
    return found[: max(1, int(max_constraints))]


def render_frontier_constraints(
    constraints: Sequence[FrontierConstraint],
    *,
    max_chars: int = 1200,
) -> str:
    """Render compact blocking branch predicates for whitebox seed analysis prompts."""
    if not constraints:
        return ""
    lines: list[str] = [
        "COVERAGE FRONTIER BLOCKING PREDICATES (craft inputs satisfying these conditions):"
    ]
    used = len(lines[0])
    for item in constraints:
        target_desc = (
            f"reaches uncovered callee '{item.target_name}'"
            if item.target_kind == "uncovered_callee"
            else f"guards memory op '{item.target_name}'"
        )
        line = (
            f"- {item.file}:{item.line} [in {item.enclosing_function}] "
            f"{item.condition} -> {target_desc}"
        )
        if used + len(line) + 1 > max_chars:
            break
        lines.append(line)
        used += len(line) + 1
    return "\n".join(lines) if len(lines) > 1 else ""


__all__ = [
    "FRONTIER_CONSTRAINTS_SCHEMA",
    "FrontierConstraint",
    "extract_coverage_frontier_constraints",
    "render_frontier_constraints",
]
