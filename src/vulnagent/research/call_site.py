"""Stage P0-1: real call-site model (roadmap 2026-10-14 P0-1).

The old ``scan_sinks`` matched *function definitions* by name and folded every
``memcpy`` into one site. That is wrong: a libc sink is an imported declaration
with no body in the target source; what matters is *which business function
calls it, at which line, with which arguments*.

When AST call-expression facts are available (from native parser), each
CallSiteRef carries exact file/line/column and argument ranges. When only the
function-level call graph is available, sites are marked ``unresolved`` and
never silently upgraded to "statically unreachable".
"""

from __future__ import annotations

from dataclasses import dataclass, field
from hashlib import sha256

from vulnagent.research.program_model import ProgramMap

__all__ = ["CallSiteRef", "extract_call_sites"]


@dataclass(frozen=True, slots=True)
class CallSiteRef:
    """One concrete call to a (possibly dangerous) callee.

    Attributes:
        site_id: stable id derived from file + enclosing + callee + occurrence.
        file: source file the call lives in (unknown if not parsed).
        line: 1-based line of the call statement, None if unknown.
        column: column of the call, None if unknown.
        enclosing_symbol: the business function that makes the call.
        resolved_callee: the callee name (e.g. "memcpy").
        arg_range: (arg_start, arg_end) if known, else None.
        evidence_ref: pointer to the source evidence (file hash + line).
        resolution_status: "resolved" if we located the statement, else
            "unresolved" (never "unreachable").
    """

    site_id: str
    file: str
    line: int | None
    column: int | None
    enclosing_symbol: str
    resolved_callee: str
    arg_range: tuple[int, int] | None
    evidence_ref: str
    resolution_status: str  # resolved | unresolved


def _site_id(file: str, enclosing: str, callee: str, occurrence: int) -> str:
    h = sha256(f"{file}|{enclosing}|{callee}|{occurrence}".encode()).hexdigest()[:12]
    return f"cs-{h}"


def extract_call_sites(
    program_map: ProgramMap,
    dangerous_names: set[str],
) -> tuple[CallSiteRef, ...]:
    """Build CallSiteRef instances from AST call-expression facts.

    When ``program_map.call_facts`` is populated (from the native parser's
    AST walk), each dangerous call gets an exact file/line/column. When only
    the function-level call graph is available, sites are emitted as
    ``unresolved``.
    """
    # Map enclosing symbol -> its source file (best effort; unknown if not found).
    sym_file: dict[str, str] = {}
    sym_hash: dict[str, str] = {}
    for s in program_map.symbols:
        sym_file[s.qualified_name] = s.file
        sym_hash[s.qualified_name] = s.file_hash
        if s.name not in sym_file:
            sym_file[s.name] = s.file
            sym_hash[s.name] = s.file_hash

    sites: list[CallSiteRef] = []
    # P0-A: the dedup key must disambiguate two calls on the same line (a
    # sibling call at a different column), two calls in the same function,
    # and the same callee line across different files. (file, line, callee)
    # alone collapsed them into one site.
    seen: set[tuple[str, int, int, str, str]] = set()

    # --- Primary: use precise AST call-expression facts. ---
    for fact in program_map.call_facts:
        callee = fact.get("callee", "")
        # Normalize: strip qualifiers, take last component.
        callee_base = callee.rsplit(".", 1)[-1].strip()
        if callee_base not in dangerous_names:
            continue
        # P0-A: the file is backfilled at the ProgramModel conversion
        # boundary. A fact without a real file (unknown) can never be a
        # "resolved" location -- it is emitted unresolved instead.
        file = fact.get("file") or "unknown"
        line = fact.get("line")
        column = fact.get("column")
        enclosing = (
            fact.get("qualified_function")
            or fact.get("function", "")
        )
        col_key = -1 if column is None else int(column)
        key = (file, int(line or 0), col_key, enclosing, callee_base)
        if key in seen:
            continue
        seen.add(key)
        fhash = fact.get("file_hash") or sym_hash.get(enclosing, "")
        args = fact.get("arguments", [])
        arg_range = (0, len(args)) if args else None
        located = bool(file and file != "unknown" and line)
        col_suffix = f":{column}" if column is not None else ""
        sites.append(
            CallSiteRef(
                site_id=_site_id(file, enclosing, callee_base, len(seen)),
                file=file,
                line=line,
                column=column,
                enclosing_symbol=enclosing,
                resolved_callee=callee_base,
                arg_range=arg_range,
                evidence_ref=(
                    f"{file}:{line}{col_suffix}#{fhash[:8]}"
                    if line else f"{file}#{fhash[:8]}"
                ),
                resolution_status="resolved" if located else "unresolved",
            )
        )

    # --- Fallback: use function-level call graph edges (unresolved). ---
    # Only skip edges already covered by AST facts; when no AST facts exist,
    # duplicate call_graph edges represent distinct call sites and are kept.
    ast_callees = {(s.file, s.resolved_callee) for s in sites}
    occurrence: dict[tuple[str, str], int] = {}
    for caller, callees in program_map.call_graph.items():
        for callee in callees:
            if callee not in dangerous_names:
                continue
            file = sym_file.get(caller, "unknown")
            # Skip if AST facts already produced this exact (file, callee) pair.
            if (file, callee) in ast_callees:
                continue
            key = (caller, callee)
            occurrence[key] = occurrence.get(key, 0) + 1
            occ = occurrence[key]
            fhash = sym_hash.get(caller, "")
            sites.append(
                CallSiteRef(
                    site_id=_site_id(file, caller, callee, occ),
                    file=file,
                    line=None,
                    column=None,
                    enclosing_symbol=caller,
                    resolved_callee=callee,
                    arg_range=None,
                    evidence_ref=f"{file}#{fhash[:8]}",
                    resolution_status="unresolved",
                )
            )
    return tuple(sites)
