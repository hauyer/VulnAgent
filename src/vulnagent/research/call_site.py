"""Stage P0-1: real call-site model (roadmap 2026-10-14 P0-1).

The old ``scan_sinks`` matched *function definitions* by name and folded every
``memcpy`` into one site. That is wrong: a libc sink is an imported declaration
with no body in the target source; what matters is *which business function
calls it, at which line, with which arguments*.

When AST call-expression facts are available (from native parser), each
CallSiteRef carries exact file/line/column and argument ranges. When only the
function-level call graph is available, sites are marked ``unresolved`` and
never silently upgraded to "statically unreachable".

Batch B (course guide §4.B): the site ID is now a pure function of the source
facts (``stable_callsite_id``) -- it binds the source snapshot, file path,
file hash, enclosing function, callee and exact line range. It no longer uses
the running ordinal of already-seen sites, so filtering with a different
dangerous-name set does not change the ID of a physical call site.
"""

from __future__ import annotations

from dataclasses import dataclass

from vulnagent.research.program_model import ProgramMap
from vulnagent.research.target_ref import (
    UNRESOLVED_PATH,
    CallSiteRegistry,
    TargetRef,
    stable_callsite_id,
)

__all__ = [
    "CallSiteRef",
    "extract_call_sites",
    "build_call_site_registry",
]


@dataclass(frozen=True, slots=True)
class CallSiteRef:
    """One concrete call to a (possibly dangerous) callee.

    Attributes:
        site_id: stable id derived from source facts (not list order).
        file: source file the call lives in (unknown if not parsed).
        line: 1-based line of the call statement, None if unknown.
        column: column of the call, None if unknown.
        enclosing_symbol: the business function that makes the call.
        resolved_callee: the callee name (e.g. "memcpy").
        arg_range: (arg_start, arg_end) if known, else None.
        evidence_ref: pointer to the source evidence (file hash + line).
        resolution_status: "resolved" if we located the statement, else
            "unresolved" (never "unreachable").
        file_hash: sha256 prefix of the containing file (Batch B).
        source_snapshot_id: identity of the source snapshot this came from.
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
    file_hash: str = ""
    source_snapshot_id: str = ""

    def to_target_ref(
        self,
        *,
        entry_api: str = "",
        entry_to_callsite_path: tuple[str, ...] = UNRESOLVED_PATH,
    ) -> TargetRef:
        """Project this call site onto the unified :class:`TargetRef`.

        ``entry_to_callsite_path`` defaults to :data:`UNRESOLVED_PATH` -- an
        entry that indirectly reaches this site through a wrapper or function
        pointer leaves the path unknown rather than inventing one.
        """
        if self.line is not None:
            loc = f"{self.file}:{self.line}"
            if self.column is not None:
                loc = f"{loc}:{self.column}"
        else:
            loc = self.file
        return TargetRef(
            source_location=loc,
            stable_callsite_id=self.site_id,
            enclosing_function=self.enclosing_symbol,
            callee_name=self.resolved_callee,
            file=self.file,
            line=self.line,
            column=self.column,
            file_hash=self.file_hash,
            source_snapshot_id=self.source_snapshot_id,
            entry_api=entry_api,
            entry_to_callsite_path=tuple(entry_to_callsite_path),
            resolution_status=self.resolution_status,
        )


def extract_call_sites(
    program_map: ProgramMap,
    dangerous_names: set[str],
) -> tuple[CallSiteRef, ...]:
    """Build CallSiteRef instances from AST call-expression facts.

    When ``program_map.call_facts`` is populated (from the native parser's
    AST walk), each dangerous call gets an exact file/line/column. When only
    the function-level call graph is available, sites are emitted as
    ``unresolved``.

    The returned ``site_id`` values are stable: the same physical call site
    gets the same ID regardless of which other dangerous names are filtered
    in or the order in which facts are visited.
    """
    snapshot_id = program_map.snapshot.snapshot_id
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
        line_int = int(line) if line else 0
        # Batch B: stable ID from the 7-field source tuple, NOT from
        # len(seen). The old ordinal moved when the dangerous-name filter
        # changed which facts were accepted; this binds the site to
        # snapshot/file/file-hash/enclosing/callee/line-range directly.
        # Sibling statements on the same line (different columns) share the
        # same file:line identity per §4.B -- column is kept on the ref for
        # disambiguation but is not part of the stable ID.
        sid = stable_callsite_id(
            source_snapshot_id=snapshot_id,
            file_path=file,
            file_hash=fhash,
            enclosing_function=enclosing,
            callee_name=callee_base,
            line_start=line_int,
            line_end=line_int,
        )
        sites.append(
            CallSiteRef(
                site_id=sid,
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
                file_hash=fhash,
                source_snapshot_id=snapshot_id,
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
            # Batch B: unresolved edges have no line to anchor on, so the
            # per-(caller,callee) occurrence is the only available
            # disambiguator. It is scoped to that edge pair and assigned in
            # call_graph order, so it does not move when the filter set
            # changes (other callees do not shift this counter).
            sid = stable_callsite_id(
                source_snapshot_id=snapshot_id,
                file_path=file,
                file_hash=fhash,
                enclosing_function=caller,
                callee_name=callee,
                line_start=0,
                line_end=0,
                column=-1,
                occurrence=occ,
            )
            sites.append(
                CallSiteRef(
                    site_id=sid,
                    file=file,
                    line=None,
                    column=None,
                    enclosing_symbol=caller,
                    resolved_callee=callee,
                    arg_range=None,
                    evidence_ref=f"{file}#{fhash[:8]}",
                    resolution_status="unresolved",
                    file_hash=fhash,
                    source_snapshot_id=snapshot_id,
                )
            )
    return tuple(sites)


def build_call_site_registry(
    program_map: ProgramMap,
    dangerous_names: set[str],
    *,
    entry_api: str = "",
) -> CallSiteRegistry:
    """Extract every dangerous call site and register it as a TargetRef.

    This is the single place that builds the registry so discovery, the
    experiment spec and the driver all resolve the same physical call site
    to the same reference. Indirectly-reached sites leave
    ``entry_to_callsite_path`` :data:`UNRESOLVED_PATH`.
    """
    registry = CallSiteRegistry()
    for cs in extract_call_sites(program_map, dangerous_names):
        registry.register(cs.to_target_ref(entry_api=entry_api))
    return registry
