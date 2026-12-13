"""Deterministic cross-file call tracing and middleware extraction.

This is the 0-LLM part of Wave L3.  Python calls come from ``ast``; JS/TS route
middleware comes from a bounded line scan.  Results are navigation hints, not a
vulnerability verdict, and every path cites a real file and line.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from vulnagent.research.symbol_outline import extract_symbol_spans

__all__ = ["CallEdge", "build_python_call_graph", "trace_call_chain",
           "inspect_middleware_chain"]

_JS_CALL_RE = re.compile(r"\b(?P<name>[A-Za-z_$][\w$]*)\s*\(")
_USE_RE = re.compile(r"\b(?:app|router|server|r)\.use\s*\((?P<arg>[^)]*)\)")
_MW_DECORATOR_RE = re.compile(r"@(?:app|router)\.middleware\b")
_ADD_MW_RE = re.compile(r"\badd_middleware\s*\((?P<arg>[^)]*)\)")
_ROUTE_RE = re.compile(
    r"\b(?:app|router|server|r)\.(?:get|post|put|patch|delete|all)\s*\((?P<args>[^)]*)\)")


@dataclass(frozen=True, slots=True)
class CallEdge:
    caller: str
    callee: str
    file: str
    line: int


def _function_name(node: ast.AST) -> str:
    return str(getattr(node, "name", "") or "")


def build_python_call_graph(root: str | Path) -> list[CallEdge]:
    root_path = Path(root).resolve()
    edges: list[CallEdge] = []
    for path in sorted(root_path.rglob("*.py")):
        if any(part in {".git", "node_modules", "dist", "build"} for part in path.parts):
            continue
        try:
            tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, SyntaxError):
            continue
        rel = path.relative_to(root_path).as_posix()
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            caller = _function_name(node)
            for child in ast.walk(node):
                if not isinstance(child, ast.Call):
                    continue
                func = child.func
                callee = ""
                if isinstance(func, ast.Name):
                    callee = func.id
                elif isinstance(func, ast.Attribute):
                    callee = func.attr
                if callee and callee != caller:
                    edges.append(CallEdge(caller, callee, rel, int(child.lineno)))
    return edges


def _build_js_call_graph(root: Path) -> list[CallEdge]:
    """Scan the full body of each JS/TS symbol, not just its declaration line."""
    edges: list[CallEdge] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in {".js", ".jsx", ".ts", ".tsx"}:
            continue
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        rel = path.relative_to(root).as_posix()
        spans = extract_symbol_spans(rel, lines)
        for span in spans:
            if span.kind not in {"function", "method", "binding", "route"}:
                continue
            start = max(0, span.start_line - 1)
            end = min(len(lines), max(span.end_line, span.start_line))
            for index in range(start, end):
                for call in _JS_CALL_RE.finditer(lines[index]):
                    callee = call.group("name")
                    if callee != span.name and callee not in {
                        "if", "for", "while", "switch", "catch", "function",
                    }:
                        edges.append(CallEdge(
                            span.name, callee, rel, index + 1))
    return edges


def build_call_graph(root: str | Path) -> list[CallEdge]:
    root_path = Path(root).resolve()
    return build_python_call_graph(root_path) + _build_js_call_graph(root_path)


def trace_call_chain(
    root: str | Path,
    symbol: str,
    *,
    direction: str = "down",
    max_hops: int = 4,
    max_paths: int = 12,
) -> dict[str, Any]:
    """BFS up/down the deterministic call graph with a hard hop cap."""
    cleaned = str(symbol or "").strip()
    if not cleaned:
        return {"tool": "trace_call_chain", "status": "invalid_symbol", "paths": []}
    if direction not in {"up", "down"}:
        return {"tool": "trace_call_chain", "status": "invalid_direction", "paths": []}
    hops = max(1, min(int(max_hops), 6))
    edges = build_call_graph(root)
    adjacency: dict[str, list[CallEdge]] = {}
    for edge in edges:
        if direction == "down":
            adjacency.setdefault(edge.caller, []).append(edge)
        else:
            adjacency.setdefault(edge.callee, []).append(edge)
    paths: list[dict[str, Any]] = []
    queue: list[tuple[str, list[CallEdge]]] = [(cleaned, [])]
    visited: set[str] = {cleaned}
    while queue and len(paths) < max(1, int(max_paths)):
        current, path = queue.pop(0)
        if len(path) >= hops:
            continue
        for edge in adjacency.get(current, []):
            next_symbol = edge.callee if direction == "down" else edge.caller
            next_path = path + [edge]
            paths.append({
                "direction": direction,
                "hops": len(next_path),
                "symbols": [cleaned] + [
                    item.callee if direction == "down" else item.caller
                    for item in next_path],
                "files": [{"file": item.file, "line": item.line} for item in next_path],
            })
            if next_symbol not in visited:
                visited.add(next_symbol)
                queue.append((next_symbol, next_path))
            if len(paths) >= max(1, int(max_paths)):
                break
    return {"tool": "trace_call_chain", "status": "ok", "symbol": cleaned,
            "direction": direction, "paths": paths,
            "edge_count": len(edges)}


def inspect_middleware_chain(
    root: str | Path,
    route_file: str,
    route_line: int,
) -> dict[str, Any]:
    """Extract global/router middleware and route-level arguments before a route."""
    root_path = Path(root).resolve()
    rel = str(route_file or "").replace("\\", "/").lstrip("./")
    path = (root_path / rel).resolve()
    if not path.is_relative_to(root_path) or not path.is_file():
        return {"tool": "inspect_middleware_chain", "status": "route_file_missing",
                "file": rel, "global": [], "route": []}
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return {"tool": "inspect_middleware_chain", "status": "read_error",
                "file": rel, "global": [], "route": []}
    end = max(1, min(int(route_line), len(lines)))
    global_middleware: list[dict[str, Any]] = []
    for index, line in enumerate(lines[:end], start=1):
        for pattern in (_USE_RE, _ADD_MW_RE):
            for match in pattern.finditer(line):
                global_middleware.append({
                    "line": index,
                    "text": match.group(0)[:240],
                    "arg": (match.groupdict().get("arg") or "").strip()[:160],
                })
        if _MW_DECORATOR_RE.search(line):
            global_middleware.append({"line": index, "text": line.strip()[:240]})
    route_middleware: list[dict[str, Any]] = []
    for index in range(max(1, end - 2), min(len(lines), end + 2) + 1):
        match = _ROUTE_RE.search(lines[index - 1])
        if not match:
            continue
        args = [item.strip() for item in match.group("args").split(",")]
        # Express: path first, handler last; middle arguments are the guards.
        for arg in args[1:-1]:
            if arg:
                route_middleware.append({"line": index, "arg": arg[:160]})
    return {
        "tool": "inspect_middleware_chain",
        "status": "ok",
        "file": rel,
        "route_line": end,
        "global": global_middleware,
        "route": route_middleware,
        "note": "textual extraction only; verify each guard is on the real route",
    }
