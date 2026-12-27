"""Bounded ``route -> sink`` slicing for JS/TS sources.

The existing TS adapter only proves call-graph reachability. This module adds a
*deliberately weak* data-flow slice: starting at one route handler it follows
``req.body`` / ``req.query`` / ``req.params`` / ``req.headers`` (and ``ctx``
variants) through at most ``max_depth`` assignment hops, plus at most one hop
into a locally declared helper when a tainted value is passed as its argument.
Guards along the way are recorded, never assumed effective.

Every result carries ``relation_status``:

- ``sliced``: a tainted value reached a sink argument;
- ``callgraph_only``: a sink call exists in the handler but argument
  propagation could not be shown;
- ``unresolved``: no sink call in the handler (or the handler was unavailable).

A missing Node runtime, a missing TypeScript package, a timeout, or malformed
helper output degrades to ``unavailable`` — never to a silent "no flows".
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any, Iterable

__all__ = [
    "SLICE_SCHEMA",
    "MAX_ROUTES",
    "render_route_slice_clues",
    "slice_typescript_routes",
]

SLICE_SCHEMA = "route-slice/1"
MAX_ROUTES = 500
PROCESS_TIMEOUT_SECONDS = 90.0
MAX_STDOUT_BYTES = 8 * 1024 * 1024
_MAX_DEPTH = 4
_MAX_PATHS = 16


def _typescript_entry() -> Path | None:
    roots = (Path(__file__).resolve().parents[3], Path.cwd().resolve())
    for root in roots:
        candidate = root / "node_modules" / "typescript" / "lib" / "typescript.js"
        try:
            candidate = candidate.resolve(strict=True)
        except OSError:
            continue
        if candidate.is_file():
            return candidate
    return None


def _unavailable(reason: str, route_count: int) -> dict[str, Any]:
    return {
        "schema": SLICE_SCHEMA,
        "status": "unavailable",
        "reason": reason,
        "routes": [],
        "summary": {
            "routes": route_count,
            "sliced": 0,
            "callgraph_only": 0,
            "unresolved": 0,
        },
    }


def slice_typescript_routes(
    *,
    source_root: Path,
    files: Iterable[tuple[str, str]],
    routes: Iterable[tuple[str, int]],
    sink_patterns: Iterable[str],
    max_depth: int = _MAX_DEPTH,
    max_paths: int = _MAX_PATHS,
) -> dict[str, Any]:
    """Slice ``routes`` against ``files`` (``(relative_path, sha256)`` pairs).

    Args:
        source_root: repository root the relative paths are resolved under.
        files: inventory of source files with their expected hashes; a mismatch
            is reported instead of being sliced from unknown bytes.
        routes: ``(entry_file, entry_line)`` pairs to slice.
        sink_patterns: callee substrings treated as sinks (reuse
            :data:`vulnagent.benchmark.sink_catalog.DANGEROUS_SINKS` at call
            sites so the sink list has one owner).
        max_depth: assignment-hop bound (hard-capped at 8 by the helper).
        max_paths: path bound per route.

    Returns:
        A dict with ``status`` (``ok`` / ``unavailable``), per-route results and
        a summary. Unavailable is explicit, never an empty success.
    """
    route_list = list(routes)[:MAX_ROUTES]
    helper = Path(__file__).with_name("typescript_route_slice.cjs")
    if not helper.is_file():
        return _unavailable("helper_missing", len(route_list))
    node = shutil.which("node")
    typescript_entry = _typescript_entry()
    if node is None:
        return _unavailable("node_runtime_unavailable", len(route_list))
    if typescript_entry is None:
        return _unavailable("typescript_runtime_unavailable", len(route_list))

    request = {
        "root": str(Path(source_root).resolve()),
        "files": [{"path": rel, "sha256": digest} for rel, digest in files],
        "routes": [
            {"entry_file": rel, "entry_line": int(line)}
            for rel, line in route_list
        ],
        "sink_patterns": [str(item) for item in sink_patterns if str(item).strip()],
        "max_depth": int(max_depth),
        "max_paths": int(max_paths),
    }
    environment = {
        key: value for key in ("PATH", "SystemRoot", "WINDIR", "TEMP", "TMP", "TMPDIR")
        if (value := os.environ.get(key)) is not None
    }
    environment["VULNAGENT_TYPESCRIPT_ENTRY"] = str(typescript_entry)
    try:
        completed = subprocess.run(
            [node, str(helper)],
            input=json.dumps(request, ensure_ascii=False),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            cwd=request["root"],
            env=environment,
            timeout=PROCESS_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return _unavailable("slice_timeout", len(route_list))
    except OSError as exc:
        return _unavailable(f"slice_launch_{type(exc).__name__.lower()}", len(route_list))

    if len(completed.stdout.encode("utf-8", errors="replace")) > MAX_STDOUT_BYTES:
        return _unavailable("slice_output_limit", len(route_list))
    try:
        payload = json.loads(completed.stdout or "{}")
    except json.JSONDecodeError:
        return _unavailable("slice_output_invalid_json", len(route_list))
    if not isinstance(payload, dict) or payload.get("error"):
        reason = str(payload.get("error")) if isinstance(payload, dict) else "invalid"
        return _unavailable(f"slice_{reason}", len(route_list))
    rows = payload.get("routes")
    if not isinstance(rows, list):
        return _unavailable("slice_missing_routes", len(route_list))
    summary = payload.get("summary") if isinstance(payload.get("summary"), dict) else {}
    return {
        "schema": SLICE_SCHEMA,
        "status": "ok",
        "reason": "",
        "routes": rows,
        "summary": {
            "routes": int(summary.get("routes") or len(rows)),
            "sliced": int(summary.get("sliced") or 0),
            "callgraph_only": int(summary.get("callgraph_only") or 0),
            "unresolved": int(summary.get("unresolved") or 0),
            "files_parsed": int(summary.get("files_parsed") or 0),
            "identity_errors": int(summary.get("identity_errors") or 0),
            "parse_errors": int(summary.get("parse_errors") or 0),
            "max_depth": int(summary.get("max_depth") or max_depth),
            "max_paths": int(summary.get("max_paths") or max_paths),
        },
    }


def render_route_slice_clues(
    result: dict[str, Any],
    *,
    max_routes: int = 8,
    max_paths: int = 4,
) -> str:
    """Render a prompt block of *sliced* routes only.

    ``callgraph_only`` / ``unresolved`` routes are deliberately excluded: they
    are not data-flow evidence, and putting them in the prompt would repeat the
    call-graph-only claim this slice exists to replace. An unavailable slicer
    renders nothing rather than a fabricated empty summary.
    """
    if not isinstance(result, dict) or result.get("status") != "ok":
        return ""
    rows = [row for row in result.get("routes") or [] if isinstance(row, dict)]
    sliced = [row for row in rows if row.get("relation_status") == "sliced"]
    if not sliced:
        return ""
    summary = result.get("summary") if isinstance(result.get("summary"), dict) else {}
    lines = [
        "PRESET ROUTE->SINK SLICES (static, bounded depth "
        f"{summary.get('max_depth', '?')}, intra-procedural; verify before use):",
    ]
    for row in sliced[:max_routes]:
        paths = [path for path in row.get("paths") or [] if isinstance(path, dict)]
        guards = [str(guard) for guard in row.get("guards") or []]
        guard_text = f"; guards seen={','.join(guards[:6])}" if guards else "; guards seen=none"
        for path in paths[:max_paths]:
            tainted = ",".join(str(item) for item in path.get("tainted") or [])
            sink_file = str(path.get("sink_file") or row.get("entry_file") or "")
            lines.append(
                f"- {row.get('entry_file')}:{row.get('entry_line')} -> "
                f"{path.get('callee')} at {sink_file}:{path.get('sink_line')} "
                f"(tainted={tainted or 'request'}{guard_text})"
            )
    lines.append(
        "Routes whose relation_status is callgraph_only were withheld: reachability "
        "alone is not parameter propagation."
    )
    return "\n".join(lines)