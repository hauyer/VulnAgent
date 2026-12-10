"""Bounded Go/Python route -> sink clues for the 4.3 route-slice surface.

The JS/TS slicer (``typescript_route_slice.cjs``) is AST-based because a
TypeScript runtime ships with the project. Go and Python get a deliberately
smaller, dependency-free extractor here: regular expressions for Go (no Go
toolchain is available offline) and :mod:`ast` for Python (stdlib only).
Zero new third-party dependencies are introduced.

Honesty rules, identical to the JS/TS slicer:

* ``sliced`` — a request-derived value provably reaches a sink argument within
  the handler body (one assignment hop is followed; nothing is type-inferred).
* ``callgraph_only`` — a sink call exists in the handler body but no traced
  request value reaches its arguments.
* ``unresolved`` — no sink call at all, or the handler body cannot be located.

A ``callgraph_only`` row never becomes ``sliced`` and is never rendered as a
data-flow fact. File identity is checked against the supplied sha256 inventory,
so bytes that changed under us are reported as ``identity_errors`` instead of
being sliced from unknown content.
"""

from __future__ import annotations

import ast
import hashlib
import re
from pathlib import Path
from typing import Any, Iterable, Sequence

__all__ = [
    "GO_SUFFIX",
    "PY_SUFFIX",
    "go_route_points",
    "python_route_points",
    "go_sink_names",
    "python_sink_names",
    "slice_multilang_routes",
    "render_multilang_route_clues",
]

GO_SUFFIX = (".go",)
PY_SUFFIX = (".py",)

MAX_ROUTES = 48
MAX_PATHS = 4
MAX_FILE_BYTES = 512 * 1024

#: Sink callees for Go. Matched as a *suffix* of the dotted callee text, so
#: ``os/exec.Command`` and ``exec.Command`` both resolve to ``exec.Command``.
_GO_SINK_SUFFIXES: tuple[str, ...] = (
    "exec.Command",
    "exec.CommandContext",
    "os.OpenFile",
    "os.Create",
    "os.Remove",
    "os.RemoveAll",
    "os.ReadFile",
    "ioutil.ReadFile",
    "os.WriteFile",
    "ioutil.WriteFile",
    "template.HTML",
    "template.JS",
    "unsafe.Pointer",
    "sql.Open",
    "http.Get",
    "http.Post",
    "net.Dial",
    "plugin.Open",
)

#: Sink callees for Python (``ast`` gives the bare/dotted name directly).
_PY_SINK_NAMES: tuple[str, ...] = (
    "os.system",
    "os.popen",
    "os.execv",
    "os.execve",
    "subprocess.run",
    "subprocess.call",
    "subprocess.Popen",
    "subprocess.check_output",
    "eval",
    "exec",
    "compile",
    "__import__",
    "pickle.loads",
    "cPickle.loads",
    "yaml.load",
    "marshal.loads",
    "shlex.split",
    "open",
    "shutil.copy",
    "shutil.copyfile",
    "requests.get",
    "requests.post",
    "requests.request",
    "urllib.request.urlopen",
    "render_template_string",
)

#: Expressions that mean "this value came from the request" (Go).
_GO_SOURCE_MARKERS: tuple[str, ...] = (
    "c.Query(",
    "c.QueryArray(",
    "c.QueryParams(",
    "c.Param(",
    "c.PostForm(",
    "c.FormValue(",
    "c.GetHeader(",
    "r.URL.Query()",
    "r.FormValue(",
    "r.PostFormValue(",
    "r.Header.Get(",
    "mux.Vars(",
    "chi.URLParam(",
    "r.PathValue(",
)

#: Expressions that mean "this value came from the request" (Python).
_PY_SOURCE_MARKERS: tuple[str, ...] = (
    "request.args",
    "request.form",
    "request.json",
    "request.data",
    "request.values",
    "request.files",
    "request.get_json",
    "request.body",
    "request.query_params",
    "request.GET",
    "request.POST",
    "sys.argv",
)

#: Sanitisation/containment shapes recorded as guards (never treated as proof).
_GUARD_MARKERS: tuple[str, ...] = (
    "startswith",
    "HasPrefix",
    "filepath.Clean",
    "os.path.abspath",
    "os.path.realpath",
    "secure_filename",
    "Clean(",
    "filepath.Abs",
    "shlex.quote",
)

_GO_HANDLE_FUNC_RE = re.compile(
    r'\b(?:http\.)?HandleFunc\(\s*"([^"]*)"\s*,\s*([\w.]+)', re.MULTILINE
)
_GO_ROUTER_METHOD_RE = re.compile(
    r"\b([\w.]+)\.(?:GET|POST|PUT|PATCH|DELETE|Any|Get|Post|Put|Patch|Delete"
    r"|Handle|HandleFunc)\(\s*\"([^\"]*)\"\s*,\s*([\w.]+)",
    re.MULTILINE,
)
_GO_FUNC_RE_TPL = r"\bfunc\s+(?:\([^)]*\)\s*)?{name}\s*\("
_GO_ASSIGN_RE = re.compile(r"([\w.]+)\s*:?=\s*(.+)")
_GO_CALL_RE = re.compile(r"([A-Za-z_][\w.]*)\s*\(")

_PY_ROUTE_DECORATOR_RE = re.compile(
    r"^\s*@\s*([\w.]+)\.(?:route|get|post|put|patch|delete)\s*\(", re.IGNORECASE
)


def go_sink_names() -> tuple[str, ...]:
    """Configured Go sink callee suffixes (single owner for the Go list)."""

    return _GO_SINK_SUFFIXES


def python_sink_names() -> tuple[str, ...]:
    """Configured Python sink callee names (single owner for the Python list)."""

    return _PY_SINK_NAMES


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _brace_body(text: str, start: int) -> str | None:
    """Return the ``{...}`` body of a Go function starting at ``start``."""

    open_at = text.find("{", start)
    if open_at < 0:
        return None
    depth = 0
    for position in range(open_at, len(text)):
        char = text[position]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return text[open_at : position + 1]
    return None


def go_route_points(text: str) -> list[tuple[int, str, str]]:
    """``(line, method, handler)`` route registrations found in Go source.

    Covers ``http.HandleFunc``, gorilla ``mux.HandleFunc``/``Handle`` and the
    gin/chi/echo ``r.GET``/``r.Get``-style registrations. Inline ``func (...)``
    literals are returned with the pseudo handler name ``func`` and scanned in
    place by :func:`_slice_go`.
    """

    points: list[tuple[int, str, str]] = []
    seen: set[int] = set()
    for pattern, method in ((_GO_HANDLE_FUNC_RE, "HandleFunc"), (_GO_ROUTER_METHOD_RE, "")):
        for match in pattern.finditer(text):
            line = _line_of(text, match.start())
            if line in seen:
                continue
            seen.add(line)
            if match.re is _GO_ROUTER_METHOD_RE:
                verb = re.search(
                    r"\.([A-Za-z]+)\(", text[match.start() : match.end()]
                )
                points.append((line, (verb.group(1) if verb else "").upper(), match.group(3)))
            else:
                points.append((line, method.upper(), match.group(2)))
    return sorted(points)


def python_route_points(text: str) -> list[tuple[int, str, str]]:
    """``(decorator_line, method, function)`` route registrations for Python."""

    points: list[tuple[int, str, str]] = []
    lines = text.splitlines()
    for index, line in enumerate(lines):
        match = _PY_ROUTE_DECORATOR_RE.match(line)
        if not match:
            continue
        verb = line[match.start() : match.end()]
        method = re.search(r"\.([A-Za-z]+)\s*\(", verb)
        function = ""
        for follow in lines[index + 1 : index + 4]:
            defined = re.match(r"\s*(?:async\s+)?def\s+([\w]+)\s*\(", follow)
            if defined:
                function = defined.group(1)
                break
        points.append((index + 1, (method.group(1) if method else "ROUTE").upper(), function))
    return points


def _go_tainted_names(body: str) -> set[str]:
    tainted: set[str] = set()
    for line in body.splitlines():
        match = _GO_ASSIGN_RE.search(line)
        if not match:
            continue
        target, expression = match.group(1), match.group(2)
        if any(marker in expression for marker in _GO_SOURCE_MARKERS) or any(
            re.search(rf"\b{re.escape(name)}\b", expression) for name in tainted
        ):
            tainted.add(target.split(".")[-1])
    return tainted


def _scan_go_body(
    body: str, *, base_line: int, relpath: str, tainted: set[str],
) -> tuple[list[dict[str, Any]], bool]:
    paths: list[dict[str, Any]] = []
    callgraph_only = False
    for match in _GO_CALL_RE.finditer(body):
        callee = match.group(1)
        if not any(callee.endswith(sink) for sink in _GO_SINK_SUFFIXES):
            continue
        # Arguments: text up to the matching close paren on the same statement.
        start = match.end()
        depth = 1
        position = start
        while position < len(body) and depth:
            if body[position] == "(":
                depth += 1
            elif body[position] == ")":
                depth -= 1
            position += 1
        arguments = body[start : position - 1]
        reaches = any(marker in arguments for marker in _GO_SOURCE_MARKERS)
        if not reaches:
            reaches = any(
                re.search(rf"\b{re.escape(name)}\b", arguments) for name in tainted
            )
        if reaches and len(paths) < MAX_PATHS:
            paths.append({
                "sink_file": relpath,
                "sink_line": base_line + body.count("\n", 0, match.start()),
                "callee": callee,
                "tainted": ["request"],
                "guards": [],
            })
        elif not reaches:
            callgraph_only = True
    return paths, callgraph_only


def _python_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _python_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _python_guards(nodes: Iterable[ast.AST]) -> list[str]:
    guards: list[str] = []
    for node in nodes:
        for child in ast.walk(node):
            if isinstance(child, (ast.If, ast.Assert)) or isinstance(child, ast.BoolOp):
                try:
                    text = ast.unparse(child.test) if isinstance(child, (ast.If, ast.Assert)) else ast.unparse(child)
                except Exception:  # pragma: no cover - defensive
                    continue
                if any(marker in text for marker in _GUARD_MARKERS):
                    label = text.strip().splitlines()[0][:120]
                    if label and label not in guards:
                        guards.append(label)
    return guards


def _scan_python_function(
    function: ast.FunctionDef | ast.AsyncFunctionDef, *, relpath: str,
) -> dict[str, Any]:
    tainted: set[str] = set()
    # FastAPI/Flask handlers receive request data as parameters; treating them
    # as request-derived is the conservative (more findings, never fewer)
    # choice, and the tier still needs a real sink call to reach the argument.
    for argument in [
        *function.args.posonlyargs,
        *function.args.args,
        *function.args.kwonlyargs,
    ]:
        if argument.arg not in {"self", "cls", "request"}:
            tainted.add(argument.arg)
    tainted.add("request")

    paths: list[dict[str, Any]] = []
    callgraph_only = False
    guards = _python_guards(function.body)
    for node in ast.walk(function):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            value = node.value
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            try:
                expression = ast.unparse(value) if value is not None else ""
            except Exception:  # pragma: no cover - defensive
                expression = ""
            if value is not None:
                derived = any(marker in expression for marker in _PY_SOURCE_MARKERS)
                if not derived:
                    derived = any(
                        re.search(rf"\b{re.escape(name)}\b", expression) for name in tainted
                    )
                if derived:
                    for target in targets:
                        for child in ast.walk(target):
                            if isinstance(child, ast.Name):
                                tainted.add(child.id)
        if not isinstance(node, ast.Call):
            continue
        callee = _python_name(node.func)
        if not callee:
            continue
        match = next(
            (name for name in _PY_SINK_NAMES if callee == name or callee.endswith("." + name)),
            "",
        )
        if not match:
            continue
        reaches = False
        for argument in [*node.args, *[keyword.value for keyword in node.keywords]]:
            try:
                text = ast.unparse(argument)
            except Exception:  # pragma: no cover - defensive
                text = ""
            if any(marker in text for marker in _PY_SOURCE_MARKERS):
                reaches = True
                break
            if any(re.search(rf"\b{re.escape(name)}\b", text) for name in tainted):
                reaches = True
                break
        if reaches:
            if len(paths) < MAX_PATHS:
                paths.append({
                    "sink_file": relpath,
                    "sink_line": int(getattr(node, "lineno", 0)),
                    "callee": callee,
                    "tainted": ["request"],
                    "guards": guards[:4],
                })
        else:
            callgraph_only = True
    if paths:
        status = "sliced"
        reason = ""
    elif callgraph_only:
        status = "callgraph_only"
        reason = "sink_without_tainted_argument"
    else:
        status = "unresolved"
        reason = "no_sink_call"
    return {"relation_status": status, "reason": reason, "paths": paths, "guards": guards}


def _slice_python(
    relpath: str, text: str, routes: Sequence[tuple[str, int]],
) -> list[dict[str, Any]]:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return [
            {
                "entry_file": relpath,
                "entry_line": line,
                "handler_line": 0,
                "relation_status": "unresolved",
                "paths": [],
                "guards": [],
                "depth_reached": 0,
                "reason": "python_parse_error",
            }
            for line in routes
        ]
    decorated: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
    by_line: dict[int, ast.FunctionDef | ast.AsyncFunctionDef] = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            decorated[node.name] = node
            by_line[int(getattr(node, "lineno", 0))] = node
    points = {line: (method, function) for line, method, function in python_route_points(text)}
    rows: list[dict[str, Any]] = []
    for line in routes:
        method, function = points.get(line, ("", ""))
        target = decorated.get(function) if function else None
        if target is None:
            target = by_line.get(line)
        if target is None:
            rows.append({
                "entry_file": relpath,
                "entry_line": line,
                "handler_line": 0,
                "relation_status": "unresolved",
                "paths": [],
                "guards": [],
                "depth_reached": 0,
                "reason": "no_enclosing_handler",
            })
            continue
        scanned = _scan_python_function(target, relpath=relpath)
        rows.append({
            "entry_file": relpath,
            "entry_line": line,
            "handler_line": int(getattr(target, "lineno", 0)),
            "relation_status": scanned["relation_status"],
            "paths": scanned["paths"],
            "guards": scanned["guards"][:8],
            "depth_reached": 1 if scanned["paths"] else 0,
            "reason": scanned["reason"],
        })
    return rows


def _slice_go(
    relpath: str, text: str, routes: Sequence[tuple[str, int]],
) -> list[dict[str, Any]]:
    points = {line: (method, handler) for line, method, handler in go_route_points(text)}
    rows: list[dict[str, Any]] = []
    for line in routes:
        _, handler = points.get(line, ("", ""))
        if handler == "func":
            # Inline closure registered directly: scan its literal body.
            line_start = sum(len(part) + 1 for part in text.splitlines()[: line - 1])
            literal = text.find("func", line_start)
            body = _brace_body(text, literal) if literal >= 0 else None
            definition = literal
            simple = "func"
        elif handler and re.fullmatch(r"[\w.]+", handler):
            simple = handler.split(".")[-1]
            definition = re.search(_GO_FUNC_RE_TPL.format(name=re.escape(simple)), text)
            body = _brace_body(text, definition.end()) if definition else None
        else:
            simple = ""
            definition = None
            body = None
        if definition is None or body is None:
            rows.append({
                "entry_file": relpath,
                "entry_line": line,
                "handler_line": 0,
                "relation_status": "unresolved",
                "paths": [],
                "guards": [],
                "depth_reached": 0,
                "reason": "handler_body_unavailable" if handler else "no_enclosing_handler",
            })
            continue
        start = definition.start() if hasattr(definition, "start") else int(definition)
        handler_line = _line_of(text, start)
        tainted = _go_tainted_names(body)
        paths, callgraph_only = _scan_go_body(
            body, base_line=handler_line, relpath=relpath, tainted=tainted,
        )
        guards = [
            marker for marker in _GUARD_MARKERS
            if marker in body
        ]
        if paths:
            status, reason = "sliced", ""
        elif callgraph_only:
            status, reason = "callgraph_only", "sink_without_tainted_argument"
        else:
            status, reason = "unresolved", "no_sink_call"
        rows.append({
            "entry_file": relpath,
            "entry_line": line,
            "handler_line": handler_line,
            "relation_status": status,
            "paths": paths,
            "guards": guards[:8],
            "depth_reached": 1 if paths else 0,
            "reason": reason,
        })
    return rows


def slice_multilang_routes(
    *,
    source_root: Path,
    files: Sequence[tuple[str, str]],
    routes: Sequence[tuple[str, int]],
    max_routes: int = MAX_ROUTES,
) -> dict[str, Any]:
    """Slice Go/Python ``routes`` against the hashed ``files`` inventory.

    Args:
        source_root: admitted workspace root the relative paths resolve under.
        files: ``(relative_path, sha256)`` pairs; a mismatch is counted in
            ``identity_errors`` and never sliced from stale bytes.
        routes: ``(entry_file, entry_line)`` pairs.
        max_routes: hard route bound.

    Returns:
        ``{"schema", "status", "reason", "routes", "summary"}`` with the same
        row shape as the JS/TS slicer plus per-language counters.
    """

    rows: list[dict[str, Any]] = []
    by_file: dict[str, list[int]] = {}
    for relpath, line in list(routes)[: max(1, int(max_routes))]:
        by_file.setdefault(str(relpath), []).append(int(line))
    files_parsed = 0
    identity_errors = 0
    parse_errors = 0
    per_language = {"go": 0, "python": 0}
    inventory = {rel: digest.lower() for rel, digest in files}
    for relpath, lines in by_file.items():
        suffix = Path(relpath).suffix.lower()
        if suffix in GO_SUFFIX:
            language = "go"
        elif suffix in PY_SUFFIX:
            language = "python"
        else:
            rows.extend({
                "entry_file": relpath,
                "entry_line": line,
                "handler_line": 0,
                "relation_status": "unresolved",
                "paths": [],
                "guards": [],
                "depth_reached": 0,
                "reason": "unsupported_language",
            } for line in lines)
            continue
        absolute = (Path(source_root) / relpath).resolve()
        try:
            raw = absolute.read_bytes()
        except OSError:
            rows.extend({
                "entry_file": relpath,
                "entry_line": line,
                "handler_line": 0,
                "relation_status": "unresolved",
                "paths": [],
                "guards": [],
                "depth_reached": 0,
                "reason": "entry_file_unavailable",
            } for line in lines)
            continue
        if len(raw) > MAX_FILE_BYTES:
            rows.extend({
                "entry_file": relpath,
                "entry_line": line,
                "handler_line": 0,
                "relation_status": "unresolved",
                "paths": [],
                "guards": [],
                "depth_reached": 0,
                "reason": "file_too_large",
            } for line in lines)
            continue
        expected = inventory.get(relpath)
        if expected and hashlib.sha256(raw).hexdigest() != expected:
            identity_errors += 1
            rows.extend({
                "entry_file": relpath,
                "entry_line": line,
                "handler_line": 0,
                "relation_status": "unresolved",
                "paths": [],
                "guards": [],
                "depth_reached": 0,
                "reason": "identity_mismatch",
            } for line in lines)
            continue
        text = raw.decode("utf-8", errors="replace")
        files_parsed += 1
        per_language[language] += 1
        if language == "go":
            rows.extend(_slice_go(relpath, text, lines))
        else:
            sliced = _slice_python(relpath, text, lines)
            if any(row["reason"] == "python_parse_error" for row in sliced):
                parse_errors += 1
            rows.extend(sliced)

    summary = {
        "routes": len(rows),
        "sliced": sum(1 for row in rows if row["relation_status"] == "sliced"),
        "callgraph_only": sum(
            1 for row in rows if row["relation_status"] == "callgraph_only"
        ),
        "unresolved": sum(1 for row in rows if row["relation_status"] == "unresolved"),
        "files_parsed": files_parsed,
        "identity_errors": identity_errors,
        "parse_errors": parse_errors,
        "languages": per_language,
    }
    return {
        "schema": "vulnagent.route_slice.multilang.v1",
        "status": "ok",
        "reason": "",
        "routes": rows,
        "summary": summary,
    }


def render_multilang_route_clues(result: dict[str, Any], *, limit: int = 8) -> str:
    """Render ``sliced`` multilang rows as prompt clues (never ``callgraph_only``)."""

    if result.get("status") != "ok":
        return ""
    lines: list[str] = []
    for row in result.get("routes") or []:
        if len(lines) >= limit:
            break
        if row.get("relation_status") != "sliced":
            continue
        for path in (row.get("paths") or [])[:2]:
            guards = ", ".join(path.get("guards") or [])
            lines.append(
                f"- route {row.get('entry_file')}:{row.get('entry_line')} -> sink "
                f"{path.get('callee')} at {path.get('sink_file')}:{path.get('sink_line')}"
                + (f" (guards: {guards})" if guards else "")
            )
    return "\n".join(lines)