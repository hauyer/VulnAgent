"""Build-free hybrid AST index & router mount/guard inheritance resolver (E2).

Upgrades code understanding beyond regex/brace heuristics using ONLY zero-new-dep
local parsers already installed in VulnAgent:

- **Python**: standard library ``ast`` (exact scopes, decorators, calls, imports,
  FastAPI ``include_router`` prefix & dependency inheritance).
- **C / C++ / Go**: installed ``tree-sitter-c``, ``tree-sitter-cpp``, and
  ``tree-sitter-go`` wheels with thread-local node keepalive for CPython 3.13
  stability (matching ``native_parser.py``).
- **TypeScript / JavaScript**: lightweight Express/NestJS mount & guard extractor
  for ``app.use("/prefix", authMw, subRouter)`` propagation.

Gracefully returns ``None`` on syntax errors or unavailable grammars so callers
fall back cleanly to ``symbol_outline.py``'s multi-language heuristic scanner.
"""

from __future__ import annotations

import ast
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from functools import lru_cache
import importlib
from pathlib import Path, PurePosixPath
import re
import threading
from typing import Any

# Thread-local keepalive for py-tree-sitter Node stability on Windows/CPython 3.13.
_TS_TLS = threading.local()

_TS_GRAMMARS: dict[str, str] = {
    "c": "tree_sitter_c",
    "cpp": "tree_sitter_cpp",
    "go": "tree_sitter_go",
}

_PY_ROUTE_METHODS = frozenset({
    "get", "post", "put", "delete", "patch", "head", "options",
    "route", "api_route", "websocket", "add_api_route", "add_url_rule",
})

_JS_IMPORT_BIND_RE = re.compile(
    r"""^\s*import\s+(?:(?P<default>[A-Za-z_$][\w$]*)|\{\s*(?P<named>[^}]+)\})\s+from\s+['"](?P<spec>\.[^'"]+)['"]"""
    r"""|^\s*(?:const|let|var)\s+(?:(?P<cjs_default>[A-Za-z_$][\w$]*)|\{\s*(?P<cjs_named>[^}]+)\})\s*=\s*require\s*\(\s*['"](?P<cjs_spec>\.[^'"]+)['"]\s*\)""",
    re.MULTILINE,
)
_JS_APP_USE_RE = re.compile(
    r"""\b(?:app|router|server|api)\s*\.\s*use\s*\((?P<args>[^;\n]{1,300})\)""",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class AstSymbolSpan:
    """Normalized symbol span returned by Python AST or Tree-sitter."""

    name: str
    kind: str  # "class" | "function" | "method" | "route" | "binding"
    start_line: int
    end_line: int
    exported: bool = True
    decorator_start_line: int | None = None
    parent_name: str = ""


@dataclass(frozen=True, slots=True)
class RouterMountInfo:
    """Inherited mount prefixes and auth/permission guards for a mounted route file."""

    relpath: str
    prefixes: tuple[str, ...] = ()
    inherited_guards: tuple[str, ...] = ()
    mounted_by: tuple[str, ...] = ()


# ---------------------------------------------------------------------------
# Python stdlib AST symbol & call-site extraction
# ---------------------------------------------------------------------------

def _decorator_route_label(dec: ast.expr) -> str | None:
    """Return ``METHOD /path`` if ``dec`` is a FastAPI/Flask/Blueprint route decorator."""
    if not isinstance(dec, ast.Call):
        return None
    func = dec.func
    attr = ""
    if isinstance(func, ast.Attribute):
        attr = func.attr.lower()
    elif isinstance(func, ast.Name):
        attr = func.id.lower()
    if attr not in _PY_ROUTE_METHODS:
        return None
    path_val = "/"
    if dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
        path_val = dec.args[0].value.strip() or "/"
    else:
        for kw in dec.keywords:
            if kw.arg in {"path", "rule"} and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                path_val = kw.value.value.strip() or "/"
                break
    return f"{attr.upper()} {path_val}"[:80]


def extract_python_ast_spans(
    lines: Sequence[str],
    *,
    max_symbols: int = 400,
) -> list[AstSymbolSpan] | None:
    """Extract exact Python symbol spans using stdlib ``ast``. Returns ``None`` on syntax error."""
    source = "\n".join(lines)
    if not source.strip():
        return []
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, TypeError):
        return None

    spans: list[AstSymbolSpan] = []

    def _visit_body(body: list[ast.stmt], parent_cls: str = "") -> None:
        for node in body:
            if len(spans) >= max_symbols:
                return
            if isinstance(node, ast.ClassDef):
                dec_start = (
                    min((d.lineno for d in node.decorator_list), default=None)
                    if node.decorator_list
                    else None
                )
                s_line = int(node.lineno)
                e_line = int(getattr(node, "end_lineno", None) or s_line)
                spans.append(
                    AstSymbolSpan(
                        name=node.name,
                        kind="class",
                        start_line=s_line,
                        end_line=max(s_line, e_line),
                        exported=not node.name.startswith("_"),
                        decorator_start_line=dec_start,
                        parent_name=parent_cls,
                    )
                )
                _visit_body(node.body, parent_cls=node.name)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                dec_start = (
                    min((d.lineno for d in node.decorator_list), default=None)
                    if node.decorator_list
                    else None
                )
                s_line = int(node.lineno)
                e_line = int(getattr(node, "end_lineno", None) or s_line)
                for dec in node.decorator_list:
                    r_label = _decorator_route_label(dec)
                    if r_label is not None and len(spans) < max_symbols:
                        spans.append(
                            AstSymbolSpan(
                                name=r_label,
                                kind="route",
                                start_line=int(dec.lineno),
                                end_line=max(int(dec.lineno), e_line),
                                exported=True,
                                decorator_start_line=dec_start,
                                parent_name=parent_cls,
                            )
                        )
                if len(spans) < max_symbols:
                    kind = "method" if parent_cls else "function"
                    spans.append(
                        AstSymbolSpan(
                            name=node.name,
                            kind=kind,
                            start_line=s_line,
                            end_line=max(s_line, e_line),
                            exported=not node.name.startswith("_"),
                            decorator_start_line=dec_start,
                            parent_name=parent_cls,
                        )
                    )
                _visit_body(node.body, parent_cls="")
            elif not parent_cls and isinstance(node, (ast.Assign, ast.AnnAssign)):
                s_line = int(node.lineno)
                e_line = int(getattr(node, "end_lineno", None) or s_line)
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for tgt in targets:
                    if isinstance(tgt, ast.Name):
                        name = tgt.id
                        if name.isupper() or e_line > s_line:
                            spans.append(
                                AstSymbolSpan(
                                    name=name,
                                    kind="binding",
                                    start_line=s_line,
                                    end_line=max(s_line, e_line),
                                    exported=not name.startswith("_"),
                                )
                            )
                            break

    _visit_body(tree.body)
    return spans


def find_python_call_enclosing_symbol(
    lines: Sequence[str],
    callee_symbol: str,
) -> tuple[str, int] | None:
    """Locate the enclosing Python function/method calling ``callee_symbol`` via AST.

    Returns ``(enclosing_name, call_lineno)`` or ``None`` if not found.
    Ignores comments, string literals, and import headers.
    """
    short = callee_symbol.rsplit(".", 1)[-1].strip()
    if not short:
        return None
    try:
        tree = ast.parse("\n".join(lines))
    except (SyntaxError, ValueError, TypeError):
        return None

    def _call_matches(call: ast.Call) -> bool:
        fn = call.func
        if isinstance(fn, ast.Name) and fn.id == short:
            return True
        if isinstance(fn, ast.Attribute) and fn.attr == short:
            return True
        return False

    best: tuple[str, int] | None = None

    def _walk_scope(stmts: list[ast.stmt], cls_name: str, fn_name: str) -> None:
        nonlocal best
        for stmt in stmts:
            if best is not None:
                return
            if isinstance(stmt, ast.ClassDef):
                _walk_scope(stmt.body, stmt.name, "")
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                full = f"{cls_name}.{stmt.name}" if cls_name else stmt.name
                # Scan calls inside this function body (excluding nested defs).
                for node in ast.walk(stmt):
                    if node is not stmt and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                        continue
                    if isinstance(node, ast.Call) and _call_matches(node):
                        best = (full, int(node.lineno))
                        return
                _walk_scope(stmt.body, cls_name, full)

    _walk_scope(tree.body, "", "")
    return best


# ---------------------------------------------------------------------------
# Tree-sitter C / C++ / Go symbol extraction (using already-installed wheels)
# ---------------------------------------------------------------------------

@lru_cache(maxsize=4)
def _ts_parser(lang: str) -> Any | None:
    mod_name = _TS_GRAMMARS.get(lang)
    if not mod_name:
        return None
    try:
        from tree_sitter import Language, Parser

        grammar = importlib.import_module(mod_name)
        return Parser(Language(grammar.language()))
    except Exception:
        return None


def _ts_keepalive() -> list[Any]:
    nodes = getattr(_TS_TLS, "nodes", None)
    if nodes is None:
        nodes = []
        _TS_TLS.nodes = nodes
    return nodes


def _ts_node_text(node: Any, raw: bytes) -> str:
    return raw[node.start_byte : node.end_byte].decode("utf-8", errors="replace").strip()


def _extract_c_declarator_name(node: Any, raw: bytes) -> tuple[str, str]:
    """Return ``(parent_class, func_name)`` from a C/C++ function declarator subtree."""
    keep = _ts_keepalive()
    stack = [node]
    while stack:
        cur = stack.pop()
        if cur is None:
            continue
        keep.append(cur)
        t = cur.type
        if t == "function_declarator":
            decl = cur.child_by_field_name("declarator")
            if decl is not None:
                keep.append(decl)
                if decl.type == "qualified_identifier":
                    txt = _ts_node_text(decl, raw)
                    if "::" in txt:
                        cls, fn = txt.rsplit("::", 1)
                        return cls.strip(), fn.strip()
                    return "", txt
                if decl.type in {"identifier", "field_identifier", "destructor_name", "operator_name"}:
                    return "", _ts_node_text(decl, raw)
                stack.append(decl)
                continue
        if t in {"pointer_declarator", "reference_declarator", "parenthesized_declarator", "attributed_declarator"}:
            inner = cur.child_by_field_name("declarator")
            if inner is not None:
                stack.append(inner)
                continue
        for child in reversed(cur.children):
            stack.append(child)
    return "", ""


def extract_treesitter_spans(
    relpath: str,
    lines: Sequence[str],
    *,
    max_symbols: int = 400,
) -> list[AstSymbolSpan] | None:
    """Extract exact C, C++, or Go symbol spans via installed Tree-sitter wheels.

    Returns ``None`` if the file suffix is not C/C++/Go or the grammar wheel is
    unavailable, allowing callers to fall back cleanly to regex extraction.
    """
    suffix = PurePosixPath(relpath).suffix.lower()
    if suffix == ".go":
        ts_lang = "go"
    elif suffix in {".c", ".h"}:
        ts_lang = "c"
    elif suffix in {".cc", ".cpp", ".cxx", ".hpp", ".hh"}:
        ts_lang = "cpp"
    else:
        return None

    parser = _ts_parser(ts_lang)
    if parser is None:
        return None
    raw = "\n".join(lines).encode("utf-8", errors="replace")
    if not raw.strip():
        return []

    keep = _ts_keepalive()
    keep.clear()
    try:
        tree = parser.parse(raw)
        root = tree.root_node
        keep.append(root)
        spans: list[AstSymbolSpan] = []

        if ts_lang == "go":
            stack = [root]
            while stack and len(spans) < max_symbols:
                node = stack.pop()
                keep.append(node)
                ntype = node.type
                if ntype == "function_declaration":
                    name_n = node.child_by_field_name("name")
                    if name_n is not None:
                        keep.append(name_n)
                        name = _ts_node_text(name_n, raw)
                        if name:
                            spans.append(
                                AstSymbolSpan(
                                    name=name,
                                    kind="function",
                                    start_line=node.start_point[0] + 1,
                                    end_line=node.end_point[0] + 1,
                                    exported=name[:1].isupper(),
                                )
                            )
                elif ntype == "method_declaration":
                    name_n = node.child_by_field_name("name")
                    recv_n = node.child_by_field_name("receiver")
                    parent = ""
                    if recv_n is not None:
                        keep.append(recv_n)
                        m = re.search(r"\*?([A-Za-z_]\w*)\s*\)", _ts_node_text(recv_n, raw))
                        if m:
                            parent = m.group(1)
                    if name_n is not None:
                        keep.append(name_n)
                        name = _ts_node_text(name_n, raw)
                        if name:
                            spans.append(
                                AstSymbolSpan(
                                    name=name,
                                    kind="method" if parent else "function",
                                    start_line=node.start_point[0] + 1,
                                    end_line=node.end_point[0] + 1,
                                    exported=name[:1].isupper(),
                                    parent_name=parent,
                                )
                            )
                elif ntype == "type_spec":
                    name_n = node.child_by_field_name("name")
                    type_n = node.child_by_field_name("type")
                    if name_n is not None and type_n is not None:
                        keep.append(name_n)
                        keep.append(type_n)
                        if type_n.type in {"struct_type", "interface_type"}:
                            name = _ts_node_text(name_n, raw)
                            if name:
                                spans.append(
                                    AstSymbolSpan(
                                        name=name,
                                        kind="class",
                                        start_line=node.start_point[0] + 1,
                                        end_line=node.end_point[0] + 1,
                                        exported=name[:1].isupper(),
                                    )
                                )
                else:
                    for ch in reversed(node.children):
                        stack.append(ch)
        else:
            # C and C++
            stack_ctx: list[tuple[Any, str]] = [(root, "")]
            while stack_ctx and len(spans) < max_symbols:
                node, cur_cls = stack_ctx.pop()
                keep.append(node)
                ntype = node.type
                if ntype in {"class_specifier", "struct_specifier"}:
                    name_n = node.child_by_field_name("name")
                    body_n = node.child_by_field_name("body")
                    cls_name = cur_cls
                    if name_n is not None and body_n is not None:
                        keep.append(name_n)
                        keep.append(body_n)
                        cls_name = _ts_node_text(name_n, raw)
                        if cls_name:
                            spans.append(
                                AstSymbolSpan(
                                    name=cls_name,
                                    kind="class",
                                    start_line=node.start_point[0] + 1,
                                    end_line=node.end_point[0] + 1,
                                    exported=True,
                                    parent_name=cur_cls,
                                )
                            )
                    if body_n is not None:
                        for ch in reversed(body_n.children):
                            stack_ctx.append((ch, cls_name))
                elif ntype == "function_definition":
                    decl = node.child_by_field_name("declarator")
                    if decl is not None:
                        parent, fn_name = _extract_c_declarator_name(decl, raw)
                        eff_parent = parent or cur_cls
                        if fn_name:
                            s_line = node.start_point[0] + 1
                            e_line = node.end_point[0] + 1
                            header_txt = _ts_node_text(node, raw)[:60]
                            spans.append(
                                AstSymbolSpan(
                                    name=fn_name,
                                    kind="method" if eff_parent else "function",
                                    start_line=s_line,
                                    end_line=max(s_line, e_line),
                                    exported=not header_txt.lstrip().startswith("static "),
                                    parent_name=eff_parent,
                                )
                            )
                else:
                    for ch in reversed(node.children):
                        stack_ctx.append((ch, cur_cls))

        spans.sort(key=lambda s: (s.start_line, s.end_line))
        return spans
    except Exception:
        return None
    finally:
        keep.clear()


# ---------------------------------------------------------------------------
# Router mount & auth/permission guard inheritance tree (FastAPI + Express)
# ---------------------------------------------------------------------------

def _resolve_module_to_relpath(
    caller_rel: str,
    spec: str,
    indexed_rels: set[str],
    *,
    is_python: bool,
) -> str | None:
    """Resolve an import module specifier to one repo-relative file path."""
    caller_dir = PurePosixPath(caller_rel).parent
    if is_python:
        dots = len(spec) - len(spec.lstrip("."))
        tail = spec.lstrip(".")
        base = caller_dir
        for _ in range(max(0, dots - 1)):
            base = base.parent
        rel_parts = tail.replace(".", "/") if tail else ""
        candidates: list[str] = []
        if dots > 0:
            joined = (base / rel_parts).as_posix().lstrip("./") if rel_parts else base.as_posix().lstrip("./")
            if joined:
                candidates.extend([f"{joined}.py", f"{joined}/__init__.py"])
        elif rel_parts:
            candidates.extend([f"{rel_parts}.py", f"{rel_parts}/__init__.py"])
            for rel in indexed_rels:
                if rel.endswith(f"/{rel_parts}.py") or rel.endswith(f"/{rel_parts}/__init__.py"):
                    return rel
        for c in candidates:
            if c in indexed_rels:
                return c
        return None

    # JS / TS relative import
    if not spec.startswith("."):
        return None
    joined = (caller_dir / spec).as_posix()
    # Normalize '..' segments
    parts: list[str] = []
    for seg in joined.split("/"):
        if seg in {"", "."}:
            continue
        if seg == "..":
            if parts:
                parts.pop()
        else:
            parts.append(seg)
    norm = "/".join(parts)
    if norm in indexed_rels:
        return norm
    for ext in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"):
        if norm + ext in indexed_rels:
            return norm + ext
        if f"{norm}/index{ext}" in indexed_rels:
            return f"{norm}/index{ext}"
    return None


def build_route_mount_tree(
    indexed_files: Sequence[tuple[str, Path]],
    guard_detector: Callable[[str], set[str]],
    *,
    max_files: int = 800,
) -> dict[str, RouterMountInfo]:
    """Infer parent-router mount prefixes and inherited auth guards across the repo.

    Supports:
    - Python FastAPI / Starlette ``app.include_router(sub_router, prefix=..., dependencies=[...])``
      and Flask ``app.register_blueprint(bp, url_prefix=...)``
    - Express / Node ``app.use("/prefix", authMiddleware, subRouter)``
    """
    indexed_rels = {rel for rel, _ in indexed_files}
    acc_prefixes: dict[str, list[str]] = {}
    acc_guards: dict[str, set[str]] = {}
    acc_mounters: dict[str, list[str]] = {}

    def _record_mount(target_rel: str, prefix: str, guards: set[str], mounter_rel: str) -> None:
        if not target_rel or target_rel == mounter_rel:
            return
        if prefix:
            plist = acc_prefixes.setdefault(target_rel, [])
            if prefix not in plist:
                plist.append(prefix)
        if guards:
            acc_guards.setdefault(target_rel, set()).update(guards)
        mlist = acc_mounters.setdefault(target_rel, [])
        if mounter_rel not in mlist:
            mlist.append(mounter_rel)

    scanned = 0
    for rel, path in indexed_files:
        if scanned >= max_files:
            break
        suffix = PurePosixPath(rel).suffix.lower()
        if suffix not in {".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        if suffix == ".py":
            if "include_router" not in text and "register_blueprint" not in text:
                continue
            scanned += 1
            try:
                tree = ast.parse(text)
            except (SyntaxError, ValueError, TypeError):
                continue
            # Map local identifier -> target relpath via Python AST imports
            ident_to_rel: dict[str, str] = {}
            for node in tree.body:
                if isinstance(node, ast.ImportFrom):
                    dots = "." * int(node.level or 0)
                    mod_spec = dots + (node.module or "")
                    mod_rel = _resolve_module_to_relpath(rel, mod_spec, indexed_rels, is_python=True)
                    for alias in node.names:
                        local = alias.asname or alias.name
                        # Try importing submodule `from .routes import files` first, then module symbol `from .files import router`
                        sub_spec = f"{mod_spec}.{alias.name}" if node.module else f"{dots}{alias.name}"
                        sub_rel = _resolve_module_to_relpath(rel, sub_spec, indexed_rels, is_python=True)
                        if sub_rel:
                            ident_to_rel[local] = sub_rel
                        elif mod_rel:
                            ident_to_rel[local] = mod_rel
                elif isinstance(node, ast.Import):
                    for alias in node.names:
                        local = alias.asname or alias.name.split(".")[0]
                        m_rel = _resolve_module_to_relpath(rel, alias.name, indexed_rels, is_python=True)
                        if m_rel:
                            ident_to_rel[local] = m_rel

            # Track per-router variable guards (e.g. `authenticated_router = VersionedAPIRouter(dependencies=[JWTBearerDep])`)
            # as well as app-level FastAPI(..., dependencies=[...]).
            app_level_guards: set[str] = set()
            router_var_guards: dict[str, set[str]] = {}
            for node in ast.walk(tree):
                if isinstance(node, (ast.Assign, ast.AnnAssign)) and isinstance(node.value, ast.Call):
                    call_node = node.value
                    fn_name = (
                        call_node.func.id if isinstance(call_node.func, ast.Name)
                        else (call_node.func.attr if isinstance(call_node.func, ast.Attribute) else "")
                    )
                    if fn_name.endswith(("FastAPI", "APIRouter", "Router")):
                        dep_guards: set[str] = set()
                        for kw in call_node.keywords:
                            if kw.arg == "dependencies":
                                seg = ast.get_source_segment(text, kw.value) or ""
                                dep_guards.update(guard_detector(seg))
                        if dep_guards:
                            if fn_name.endswith("FastAPI"):
                                app_level_guards.update(dep_guards)
                            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                            for tgt in targets:
                                if isinstance(tgt, ast.Name):
                                    router_var_guards.setdefault(tgt.id, set()).update(dep_guards)
                elif isinstance(node, ast.Call):
                    fn_name = (
                        node.func.id if isinstance(node.func, ast.Name)
                        else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
                    )
                    if fn_name.endswith("FastAPI"):
                        for kw in node.keywords:
                            if kw.arg == "dependencies":
                                seg = ast.get_source_segment(text, kw.value) or ""
                                app_level_guards.update(guard_detector(seg))

            for node in ast.walk(tree):
                if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                    continue
                if node.func.attr not in {"include_router", "register_blueprint"}:
                    continue
                if not node.args:
                    continue
                arg0 = node.args[0]
                target_ident = ""
                if isinstance(arg0, ast.Name):
                    target_ident = arg0.id
                elif isinstance(arg0, ast.Attribute) and isinstance(arg0.value, ast.Name):
                    target_ident = arg0.value.id
                target_rel = ident_to_rel.get(target_ident)
                if not target_rel:
                    continue
                prefix = ""
                receiver_name = node.func.value.id if isinstance(node.func.value, ast.Name) else ""
                mount_guards = set(app_level_guards)
                if receiver_name and receiver_name in router_var_guards:
                    mount_guards.update(router_var_guards[receiver_name])
                for kw in node.keywords:
                    if kw.arg in {"prefix", "url_prefix"} and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                        prefix = kw.value.value.strip()
                    elif kw.arg == "dependencies":
                        seg = ast.get_source_segment(text, kw.value) or ""
                        mount_guards.update(guard_detector(seg))
                _record_mount(target_rel, prefix, mount_guards, rel)

        else:
            # TypeScript / JavaScript Express-style `.use("/prefix", middleware..., router)`
            if ".use(" not in text:
                continue
            scanned += 1
            ident_to_rel = {}
            for m in _JS_IMPORT_BIND_RE.finditer(text):
                spec = m.group("spec") or m.group("cjs_spec") or ""
                resolved = _resolve_module_to_relpath(rel, spec, indexed_rels, is_python=False)
                if not resolved:
                    continue
                d_name = m.group("default") or m.group("cjs_default")
                if d_name:
                    ident_to_rel[d_name] = resolved
                named = m.group("named") or m.group("cjs_named") or ""
                for part in named.split(","):
                    tok = part.strip().split(" as ")[-1].split(":")[-1].strip()
                    if tok:
                        ident_to_rel[tok] = resolved
            if not ident_to_rel:
                continue
            for um in _JS_APP_USE_RE.finditer(text):
                args_str = um.group("args")
                parts = [p.strip() for p in args_str.split(",") if p.strip()]
                if not parts:
                    continue
                prefix = ""
                if parts[0].startswith(("'", '"', "`")):
                    prefix = parts[0].strip("'\"`")
                    rest = parts[1:]
                else:
                    rest = parts
                if not rest:
                    continue
                target_token = rest[-1].split("(")[0].strip()
                target_rel = ident_to_rel.get(target_token)
                if not target_rel:
                    continue
                mw_text = ", ".join(rest[:-1])
                guards = guard_detector(mw_text)
                _record_mount(target_rel, prefix, guards, rel)

    out: dict[str, RouterMountInfo] = {}
    all_targets = set(acc_prefixes) | set(acc_guards) | set(acc_mounters)
    for target_rel in sorted(all_targets):
        out[target_rel] = RouterMountInfo(
            relpath=target_rel,
            prefixes=tuple(acc_prefixes.get(target_rel, ())[:4]),
            inherited_guards=tuple(sorted(acc_guards.get(target_rel, set()))),
            mounted_by=tuple(acc_mounters.get(target_rel, ())[:4]),
        )
    return out


__all__ = [
    "AstSymbolSpan",
    "RouterMountInfo",
    "build_route_mount_tree",
    "extract_python_ast_spans",
    "extract_treesitter_spans",
    "find_python_call_enclosing_symbol",
]
