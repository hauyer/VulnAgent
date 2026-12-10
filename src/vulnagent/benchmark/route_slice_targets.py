"""Which JS/TS files and lines the route slicer should actually look at.

The slicer itself (``benchmark/typescript_slicing.py``) is honest but dumb about
*inputs*: given ``(file, line)`` it slices the enclosing function. Two silent
failure modes used to make it return nothing on real repositories:

* every seed file was sliced at ``line=1`` (usually an ``import`` line), so
  ``findEnclosingFunction`` found no handler and every route came back
  ``no_enclosing_handler``;
* only the route file itself was parsed, so the common
  ``route.ts -> controller.ts -> service.ts`` layout never resolved the sink,
  even though the slicer already follows one hop into locally declared helpers.

This module answers the two questions statically and cheaply: where are the
route/handler entry points in a file, and which local files does it import?
It is deliberately regex-based: type information is not needed to find
``router.post(`` or ``from "./controller"``, and a wrong answer only costs a
missed clue, never a fabricated one.
"""

from __future__ import annotations

import re
from pathlib import Path, PurePosixPath

__all__ = [
    "JS_TS_SUFFIXES",
    "exported_handler_lines",
    "local_import_targets",
    "route_declaration_lines",
    "route_points_for_text",
]

JS_TS_SUFFIXES: tuple[str, ...] = (".ts", ".tsx", ".js", ".mjs", ".cjs", ".jsx")

#: ``app.get(`` / ``router.post(`` / ``this.app.use(`` / ``fastify.route(``.
#: The receiver must look like an app/router object: ``Map.get(`` and
#: ``headers.get(`` must not become "routes".
_ROUTE_CALL_RE = re.compile(
    r"^[ \t]*(?:[\w$]+\.)*[\w$]*"
    r"(?:app|router|server|api|fastify|route|routes|express)"
    r"[\w$]*\s*\.\s*(?:get|post|put|patch|delete|del|all|use|route)\s*\(",
    re.IGNORECASE | re.MULTILINE,
)

#: ``export async function handler(`` / ``export const handler = async (``.
_EXPORTED_HANDLER_RE = re.compile(
    r"^[ \t]*export\s+(?:default\s+)?(?:async\s+)?(?:"
    r"function\s+[\w$]+|const\s+[\w$]+\s*=\s*(?:async\s*)?(?:\(|function\b))",
    re.MULTILINE,
)

#: Class-style node/plugin handlers (n8n ``execute()``, custom ``handle()``).
_CLASS_HANDLER_RE = re.compile(
    r"^[ \t]{2,}(?:public\s+|private\s+|protected\s+|static\s+|async\s+)*"
    r"(?:execute|handle|handler|handleRequest|run)\s*\(",
    re.MULTILINE,
)

_FROM_RE = re.compile(r"""\bfrom\s+['"](\.{1,2}/[^'"]+)['"]""")
_REQUIRE_RE = re.compile(r"""\brequire\(\s*['"](\.{1,2}/[^'"]+)['"]\s*\)""")

#: Next.js App Router and SvelteKit ``+server.ts``: the HTTP method *is* the
#: handler, so ``export async function POST(`` is a route entry point even
#: though no router object is ever called.
_EXPORTED_HTTP_METHOD_RE = re.compile(
    r"^[ \t]*export\s+(?:async\s+)?function\s+"
    r"(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s*\(",
    re.MULTILINE,
)

#: NestJS: ``@Get(':id')`` / ``@Post()`` handlers on a ``@Controller`` class.
_NEST_DECORATOR_RE = re.compile(
    r"^[ \t]*@(?:Get|Post|Put|Patch|Delete|All|Controller)\s*\(",
    re.MULTILINE,
)


def _line_numbers(pattern: re.Pattern[str], text: str, limit: int) -> list[int]:
    found: list[int] = []
    seen: set[int] = set()
    for match in pattern.finditer(text):
        line = text.count("\n", 0, match.start()) + 1
        if line not in seen:
            seen.add(line)
            found.append(line)
        if len(found) >= limit:
            break
    return found


def route_declaration_lines(text: str, *, limit: int = 6) -> list[int]:
    """1-based lines of ``app.get`` / ``router.post`` / ``fastify.route`` calls.

    Also covers file-based routers (Next.js App Router, SvelteKit
    ``+server.ts``) whose exported HTTP-method function is the route, and
    NestJS ``@Get/@Post/@Controller`` decorators.
    """

    found = _line_numbers(_ROUTE_CALL_RE, text, limit)
    for pattern in (_EXPORTED_HTTP_METHOD_RE, _NEST_DECORATOR_RE):
        if len(found) >= limit:
            break
        for line in _line_numbers(pattern, text, limit):
            if line not in found:
                found.append(line)
            if len(found) >= limit:
                break
    return sorted(found)


def exported_handler_lines(text: str, *, limit: int = 4) -> list[int]:
    """1-based lines that declare an exported or class-level handler."""

    exported = _line_numbers(_EXPORTED_HANDLER_RE, text, limit)
    if len(exported) < limit:
        for line in _line_numbers(_CLASS_HANDLER_RE, text, limit):
            if line not in exported:
                exported.append(line)
            if len(exported) >= limit:
                break
    return sorted(exported)


def route_points_for_text(
    text: str, *, anomaly_line: int = 0, limit: int = 4,
) -> list[int]:
    """Ordered, deduped entry points for one file.

    Route declarations win, then the anomaly line the caller already believes
    is a route, then exported/class handlers. A file with none yields an empty
    list: slicing ``line=1`` would only produce ``no_enclosing_handler`` noise.
    """

    points: list[int] = []
    for line in route_declaration_lines(text, limit=limit):
        if line not in points:
            points.append(line)
    if 1 <= anomaly_line and anomaly_line not in points and len(points) < limit:
        points.append(anomaly_line)
    if len(points) < limit:
        for line in exported_handler_lines(text, limit=limit - len(points)):
            if line not in points:
                points.append(line)
    return points[:limit]


def _normalize(parts: PurePosixPath) -> str | None:
    out: list[str] = []
    for part in parts.parts:
        if part in ("", "."):
            continue
        if part == "..":
            if not out:
                return None
            out.pop()
            continue
        out.append(part)
    return "/".join(out) if out else None


def _candidate_paths(spec: str) -> list[str]:
    base = PurePosixPath(spec)
    if base.suffix.lower() in JS_TS_SUFFIXES:
        return [spec]
    return [f"{spec}{suffix}" for suffix in JS_TS_SUFFIXES] + [
        f"{spec}/index{suffix}" for suffix in JS_TS_SUFFIXES
    ]


def local_import_targets(
    relpath: str,
    text: str,
    source_root: Path,
    *,
    limit: int = 12,
) -> list[str]:
    """Relative ``import`` / ``require`` specifiers resolved to real files.

    Only local, in-tree, JS/TS files are returned. Package imports, absolute
    paths and anything escaping ``source_root`` are dropped: the slicer must
    never read bytes outside the admitted workspace.
    """

    specs: list[tuple[int, str]] = []
    for pattern in (_FROM_RE, _REQUIRE_RE):
        for match in pattern.finditer(text):
            spec = match.group(1)
            if spec and all(spec != seen for _, seen in specs):
                specs.append((match.start(), spec))

    parent = PurePosixPath(relpath).parent
    resolved: list[str] = []
    for _, spec in sorted(specs):
        target = _normalize(parent / spec) if spec else None
        if target is None:
            continue
        for candidate in _candidate_paths(target):
            if candidate in resolved:
                continue
            if not candidate.lower().endswith(JS_TS_SUFFIXES):
                continue
            try:
                if not (source_root / candidate).is_file():
                    continue
            except OSError:
                continue
            resolved.append(candidate)
            break
        if len(resolved) >= limit:
            break
    return resolved