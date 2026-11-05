"""W3 / R5.1: build ONE ProgramIndex for the immutable source snapshot, synchronously.

``index_from_ingest_and_map`` folds the ingest-time declared entries (header
public APIs) with a ProgramMap's call facts into one identity. The heavy
``ProgramModelProvider`` parser is async and pulls tree-sitter; the research
discovery thread is synchronous and must not block on it. This module provides a
deterministic, dependency-free static scan of the target sources that produces
real call-expression facts (file + line + column + callee + enclosing function).

R5.1 honesty boundary: this is a *source-masked* heuristic scan, not a full AST
parse. It is labelled ``parser="regex-static-v2"`` on the resulting facts.
Compared with the old ``regex-static`` baseline it now:

* strips ``//`` and ``/* */`` comments, string and char literals, and
  preprocessor lines BEFORE matching, so a dangerous name mentioned only in a
  comment, a format string, or a ``#define`` is never a false call site;
* tracks brace depth and the enclosing function, so every call fact carries a
  real ``enclosing_function`` (the old scan left it empty);
* only emits a dangerous-name match that occurs *inside a function body* -- a
  file-scope prototype such as ``size_t strcpy(char*, const char*);`` is a
  DECLARATION, not a call, and is deliberately not counted;
* scans ``.c/.cc/.cpp/.cxx/.h/.hpp/.hxx`` (single-header C++ libraries were
  silently missing before, when only ``*.c`` was read);
* keeps the immutable source-snapshot identity (each file fact binds its sha256).

Indirect / ambiguous paths stay unresolved exactly as the rest of the ProgramIndex
machinery requires. This is a precision clue, not a call-graph reachability
verdict -- callers must not treat it as an AST.
"""

from __future__ import annotations

import asyncio
import hashlib
import re
from pathlib import Path

from vulnagent.research.hypothesis_generator import DANGEROUS
from vulnagent.research.program_index import ProgramIndex, index_from_ingest_and_map
from vulnagent.research.program_model import (
    ProgramMap,
    ProgramModelProvider,
    RepoSnapshot,
)

__all__ = [
    "build_sync_program_index",
    "scan_dangerous_call_facts",
    "mask_source_code",
    "SUPPORTED_SOURCE_EXTENSIONS",
]

#: ``callee(`` word boundary so ``strcpy_s`` does not match ``strcpy``.
_CALL_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(")

#: C/C++ source + single-header extensions supported by the synchronous scan.
SUPPORTED_SOURCE_EXTENSIONS = (
    ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".hxx",
)

#: A C/C++ function-identifier token, allowing C++ ``::`` qualification.
_FUNC_NAME_RE = re.compile(r"([A-Za-z_:][A-Za-z0-9_:]*)\s*\(")

#: Brace balance tracked per file so a call is only credited inside a body.


def mask_source_code(text: str) -> str:
    """Blank out comments, string literals and char literals, keeping positions.

    Returns a string the same length (newlines preserved) where every character
    inside a line comment, block comment, string literal or char literal is a
    space. Braces and parentheses inside comments/strings are therefore invisible
    to the structural scan, which is exactly what we want. Preprocessor lines
    (``# ...``) are filtered out by the caller.
    """
    out: list[str] = []
    i = 0
    n = len(text)
    in_line = False
    in_block = False
    in_string = False
    in_char = False
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if in_line:
            out.append("\n" if c == "\n" else " ")
            if c == "\n":
                in_line = False
            i += 1
            continue
        if in_block:
            out.append("\n" if c == "\n" else " ")
            if c == "*" and nxt == "/":
                out.append(" ")
                i += 2
                in_block = False
                continue
            i += 1
            continue
        if in_string:
            if c == "\\" and i + 1 < n:
                out.append(" ")
                out.append(" ")
                i += 2
                continue
            out.append("\n" if c == "\n" else " ")
            if c == '"':
                in_string = False
            i += 1
            continue
        if in_char:
            if c == "\\" and i + 1 < n:
                out.append(" ")
                out.append(" ")
                i += 2
                continue
            out.append(" ")
            if c == "'":
                in_char = False
            i += 1
            continue
        if c == "/" and nxt == "/":
            out.append(" ")
            out.append(" ")
            in_line = True
            i += 2
            continue
        if c == "/" and nxt == "*":
            out.append(" ")
            out.append(" ")
            in_block = True
            i += 2
            continue
        if c == '"':
            out.append(" ")
            in_string = True
            i += 1
            continue
        if c == "'":
            out.append(" ")
            in_char = True
            i += 1
            continue
        out.append(c)
        i += 1
    return "".join(out)


_SCOPE_KEYWORDS = frozenset({
    "if", "for", "while", "switch", "do", "else", "try", "catch",
    "namespace", "struct", "class", "enum", "union", "extern", "template",
    "synchronized", "function",
})


def _extract_enclosing_name(cand: str) -> str:
    """Best-effort function name from signature text before an opening brace.

    Returns "" when the brace is not a function body (control statement,
    namespace/struct scope, initializer) -- never a guessed name.
    """
    matches = list(_FUNC_NAME_RE.finditer(cand))
    if not matches:
        return ""
    name = matches[-1].group(1).strip(":")
    if name in _SCOPE_KEYWORDS:
        return ""
    return name


def _scan_file_facts(
    masked: str,
    *,
    rel: str,
    fhash: str,
    dangerous: set[str],
) -> list[dict]:
    """Walk one masked source file and emit dangerous call facts in a body.

    A brace-depth stack tracks the enclosing function per nesting level, so a
    function defined inside a C++ namespace (or a K&R ``{`` on its own line)
    still gets a real enclosing name. Control-statement and scope braces
    inherit the parent enclosing name instead of overwriting it.
    """
    facts: list[dict] = []
    stack: list[str] = [""]  # enclosing name per brace level; level 0 = file
    prev_line = ""
    for lineno, line in enumerate(masked.splitlines(), start=1):
        stripped = line.lstrip()
        # Preprocessor directives / conditional-compile lines: do not expand
        # macros, so ``#define CALL(x) strcpy(a,x)`` can never be a call site.
        if stripped.startswith("#"):
            continue

        buf = ""
        # Track enclosing per column so calls on a single-line function
        # ``f(){strcpy();}`` are attributed to f even though the closing brace
        # pops the stack before the line ends.
        enclosing_at_col: list[str] = []
        for ch in line:
            if ch == "{":
                cand = buf.strip()
                if not cand:
                    # K&R: opening brace on its own line -> use previous line.
                    cand = prev_line.strip()
                name = _extract_enclosing_name(cand)
                # No function name here -> inherit parent scope (namespace/block).
                stack.append(name or stack[-1])
                buf = ""
            elif ch == "}":
                if len(stack) > 1:
                    stack.pop()
                buf = ""
            else:
                buf += ch
            enclosing_at_col.append(stack[-1] if len(stack) > 1 else "")

        for m in _CALL_RE.finditer(line):
            callee = m.group(1)
            if callee not in dangerous:
                continue
            col = m.start()
            enc = enclosing_at_col[col] if col < len(enclosing_at_col) else ""
            if not enc:  # only inside a function body
                continue
            facts.append({
                "callee": callee,
                "file": rel,
                "line": lineno,
                "column": col + 1,
                "qualified_function": enc,
                "function": enc,
                "file_hash": fhash,
                "parser": "regex-static-v2",
            })
        prev_line = line
    return facts


def scan_dangerous_call_facts(
    source_dir: Path,
    *,
    dangerous: set[str] | None = None,
    max_bytes_per_file: int = 4 * 1024 * 1024,
) -> list[dict]:
    """Scan supported C/C++ source/header files under ``source_dir`` for calls.

    Returns call facts shaped for ``research.call_site.extract_call_sites``:
    ``{callee, file, line, column, qualified_function, function, file_hash,
    parser}``. Each fact is a concrete call site with a real file:line AND a real
    enclosing function -- never a header declaration, never a comment/string
    mention, never a preprocessor macro expansion.

    Files that cannot be read are skipped (reported as unresolved by the
    registry), never fabricated.
    """
    dangerous = dangerous or DANGEROUS
    facts: list[dict] = []
    root = Path(source_dir)
    if not root.is_dir():
        return facts
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if path.suffix.lower() not in SUPPORTED_SOURCE_EXTENSIONS:
            continue
        # Skip build output / the generated harness / VCS metadata if it lands
        # inside the tree.
        if any(
            part in {"build", "buildtree-fixed", ".git", "build-v0", "build-v1"}
            for part in path.relative_to(root).parts
        ):
            continue
        try:
            if path.stat().st_size > max_bytes_per_file:
                continue
            raw = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = path.relative_to(root).as_posix()
        try:
            fhash = hashlib.sha256(path.read_bytes()).hexdigest()[:16]
        except OSError:
            fhash = ""
        masked = mask_source_code(raw)
        facts.extend(
            _scan_file_facts(
                masked, rel=rel, fhash=fhash, dangerous=dangerous,
            )
        )
    return facts


def build_sync_program_index(
    *,
    source_dir: Path,
    ingest_result: object | None,
    source_snapshot_id: str,
    taint_entry_names: object | None = None,
    taint_scope_files: object | None = None,
) -> ProgramIndex:
    """Assemble the one ProgramIndex for this task's immutable source snapshot.

    Combines:
      * declared public entries from the ingest result (header APIs), and
      * concrete dangerous call sites scanned from the target C/C++ sources.

    Both live under one ``source_snapshot_id``. The result is persisted and
    consumed by hypotheses, coverage layering and the report.

    ``taint_entry_names`` is the AUD-18 explicit entry population carried by the
    request; it is passed through untouched to ``index_from_ingest_and_map``,
    which normalizes and freezes it. ``taint_scope_files`` is the companion
    source-file scope and is passed through the same way (``None`` = no scope).
    """
    """Build a task-bound index, preferring the native parser and call graph.

    Discovery calls this from its worker thread, where ``asyncio.run`` can
    safely await the existing SourceProjectParser. If that parser cannot run
    or the project has no supported source facts, retain the bounded
    regex-static fallback and mark its limits in ProgramIndex rather than
    inventing entry reachability.
    """
    native_error = ""
    try:
        program_map = asyncio.run(ProgramModelProvider().build(
            source_dir,
            project_identity=source_dir.name,
            task_id="research-index",
            target_id=source_snapshot_id or "target",
            source_snapshot_id=source_snapshot_id,
        ))
        if program_map.snapshot.scanned and (
            program_map.snapshot.files or program_map.symbols
            or program_map.call_facts or program_map.call_graph
        ):
            return index_from_ingest_and_map(
                ingest_result, program_map,
                source_snapshot_id=source_snapshot_id,
                taint_entry_names=taint_entry_names,
                taint_scope_files=taint_scope_files,
            )
        native_error = "native parser returned no supported source facts"
    except Exception as exc:
        # This worker is the existing research execution boundary. Parser
        # failure degrades to the read-only heuristic scan; it never becomes a
        # positive or negative reachability claim.
        native_error = f"native parser unavailable ({type(exc).__name__})"

    facts = scan_dangerous_call_facts(source_dir)
    pm = ProgramMap(
        snapshot=RepoSnapshot(
            snapshot_id=source_snapshot_id,
            project_identity=Path(source_dir).name,
            commit="",
            target_dir=str(source_dir),
            files=tuple(sorted({f["file"] for f in facts})),
            parse_errors=(native_error,) if native_error else (),
            scanned=True,
        ),
        call_facts=tuple(facts),
        parser_version="regex-static",
    )
    return index_from_ingest_and_map(
        ingest_result, pm, source_snapshot_id=source_snapshot_id,
        taint_entry_names=taint_entry_names,
        taint_scope_files=taint_scope_files,
    )
