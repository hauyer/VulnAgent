"""Stage B1: Fuzz Introspector-style coverage profile (roadmap §2 B1).

ProgramMap (``program_model.py``) is the *map*: it records every symbol and the
call graph. This module is the *sight* on top of that map -- it turns the map
into a short, actionable list for the Lead agent:

  * ``complex_functions``  -- the largest/most complex functions (a size proxy:
    definition line count). Complex functions are where deep state machines and
    bug-prone logic live, so they are the highest-value fuzz targets.
  * ``reachable_functions``  -- functions reachable from the declared entry
    points via the static call graph (what a fuzz campaign *could* reach).
  * ``unreachable_functions`` -- defined functions the static call graph cannot
    reach from any entry point (dead / only-dynamically-dispatched code).

The profile is a *hint*, not a verdict: it feeds the Lead hypothesis prompt
("aim at these functions / these gaps"), exactly as roadmap B1 describes. It
never mutates the frozen contracts and is read-only over ProgramMap.

ISOLATION: the profile only consumes the target's own symbol/call-graph
structure. It carries no CVE id, no answer, no trigger shape.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field

from vulnagent.research.program_model import ProgramMap, SymbolRef
from vulnagent.research.call_site import CallSiteRef, extract_call_sites
from vulnagent.research.reachability import classify_reachable
from vulnagent.research.sink_catalog import (
    DANGEROUS_SINKS,
    SinkSite,
)

__all__ = ["FunctionComplexity", "CoverageProfile", "build_profile"]

#: Parser boundary tokens every structured fuzz campaign benefits from, plus the
#: JSON/YAML/XML structural delimiters (roadmap A4 / B1 automatic dictionary).
_BASE_DICTIONARY: tuple[str, ...] = (
    "{", "}", "[", "]", ":", ",", '"', "true", "false", "null",
    "\\u", "=", "(", ")", "<", ">", "&",
)


@dataclass(frozen=True, slots=True)
class FunctionComplexity:
    """One function ranked by its definition size (a complexity proxy)."""

    name: str
    file: str
    line_start: int
    line_end: int
    lines: int  # line_end - line_start, the size proxy


@dataclass(frozen=True, slots=True)
class CoverageProfile:
    complex_functions: tuple[FunctionComplexity, ...] = ()
    reachable_functions: tuple[str, ...] = ()
    unreachable_functions: tuple[str, ...] = ()
    #: Dangerous sinks located in the program (II-1).
    sink_sites: tuple[SinkSite, ...] = ()
    #: Single source of truth for dangerous calls (WP1): every coverage /
    #: hypothesis path consumes these CallSiteRefs. ``sink_sites`` above is
    #: a compatibility adapter derived from these.
    call_sites: tuple[CallSiteRef, ...] = ()
    #: Sinks that are reachable AND not observed in the coverage snapshot.
    #: Empty when coverage is unknown — never a "not covered" claim.
    reachable_uncalled_sinks: tuple[str, ...] = ()
    #: High-complexity functions that are reachable but not yet covered —
    #: the `-focus_function` targets for the next fuzz round. When coverage
    #: is unknown, only the reachability-based guidance is emitted and
    #: ``coverage_unknown`` is True.
    focus_targets: tuple[FunctionComplexity, ...] = ()
    #: Suggested libFuzzer dictionary (boundary + structural delimiters).
    suggested_dictionary: tuple[str, ...] = ()
    #: True when no coverage snapshot was provided: "uncalled" and "not
    #: covered" are NOT claimed; reachability guidance stays available.
    coverage_unknown: bool = False
    #: True when the entry->sink path enumeration hit its bound; preserved so
    #: the caller records the actual truncation instead of a full answer.
    truncated: bool = False

    def summary_text(self, max_complex: int = 8) -> str:
        """Ada Logics 6-field digest for the Lead hypothesis prompt.

        Fields: (1) complex top functions, (2) reachable/unreachable counts,
        (3) reachable-uncalled sinks, (4) focus targets, (5) suggested
        dictionary size, (6) current coverage gap (unreachable sample).
        """
        parts: list[str] = []
        heads = ", ".join(
            f"{c.name}({c.lines}L@{c.file})" for c in self.complex_functions[:max_complex]
        )
        # Field 1: complex targets.
        parts.append(f"complex_top_{max_complex}: {heads or 'none'}")
        # Field 2: reachability counts.
        parts.append(
            f"reachable={len(self.reachable_functions)} "
            f"unreachable_static={len(self.unreachable_functions)}"
        )
        if self.coverage_unknown:
            parts.append("coverage=unknown (no snapshot; 'uncalled' not claimed)")
        if self.truncated:
            parts.append("reachability=truncated (path bound hit)")
        # Field 3: reachable-but-uncalled sinks (the gap to aim at).
        if self.reachable_uncalled_sinks:
            parts.append(
                "uncalled_sinks: " + ", ".join(self.reachable_uncalled_sinks[:8])
            )
        # Field 4: focus targets.
        if self.focus_targets:
            ft = ", ".join(c.name for c in self.focus_targets[:8])
            parts.append(f"focus_targets: {ft}")
        # Field 5: suggested dictionary size.
        parts.append(f"suggested_dictionary_tokens={len(self.suggested_dictionary)}")
        # Field 6: coverage gap (unreachable sample).
        if self.unreachable_functions:
            sample = ", ".join(self.unreachable_functions[:8])
            parts.append(f"unreachable_sample: {sample}")
        return "\n".join(parts)


def _entry_names(pm: ProgramMap) -> set[str]:
    names: set[str] = set()
    for ep in pm.entry_points:
        if isinstance(ep, dict):
            for key in ("name", "qualified_name", "symbol"):
                v = ep.get(key)
                if isinstance(v, str) and v:
                    names.add(v)
    return names


def _reachable_from_entries(pm: ProgramMap) -> set[str]:
    """BFS over the static call graph starting from entry points."""
    seen: set[str] = set()
    queue: deque[str] = deque(_entry_names(pm))
    while queue:
        fn = queue.popleft()
        if fn in seen:
            continue
        seen.add(fn)
        for callee in pm.call_graph.get(fn, ()):
            if callee not in seen:
                queue.append(callee)
    return seen


def _is_function(sym: SymbolRef) -> bool:
    return (sym.kind or "function") == "function"


def _sink_sites_from_calls(
    pm: ProgramMap, call_sites: tuple[CallSiteRef, ...]
) -> tuple[SinkSite, ...]:
    """Compatibility adapter: derive the legacy SinkSite set from the
    authoritative CallSiteRef set (WP1). Each call site binds to its
    enclosing SymbolRef; a synthetic location is used only when the
    enclosing function is absent from the map."""
    by_name = {s.name: s for s in DANGEROUS_SINKS}
    out: list[SinkSite] = []
    seen: set[str] = set()
    for cs in call_sites:
        if cs.site_id in seen:
            continue
        seen.add(cs.site_id)
        sym = pm.symbol(cs.enclosing_symbol)
        if sym is None:
            sym = SymbolRef(
                name=cs.enclosing_symbol,
                qualified_name=cs.enclosing_symbol,
                kind="function",
                file=cs.file or "unknown",
                line_start=cs.line or 1,
                line_end=cs.line or 1,
                file_hash="",
                completeness="unknown",
            )
        sink = by_name.get(cs.resolved_callee)
        if sink is not None:
            out.append(SinkSite(sink=sink, location=sym))
    return tuple(out)


def build_profile(
    pm: ProgramMap,
    *,
    top_n: int = 10,
    covered: set[str] | None = None,
) -> CoverageProfile:
    """Build a B1 coverage profile from a (already built) ProgramMap.

    Args:
        pm: built ProgramMap.
        top_n: how many high-complexity functions to surface.
        covered: optional set of function names observed in the coverage
                 snapshot (what the fuzz run actually executed). Used to
                 derive ``reachable_uncalled_sinks`` and ``focus_targets``.
    """
    funcs = [s for s in pm.symbols if _is_function(s)]

    # Complexity: rank by definition size (lines), descending.
    sized = [
        FunctionComplexity(
            name=s.name,
            file=s.file,
            line_start=s.line_start,
            line_end=s.line_end,
            lines=max(1, s.line_end - s.line_start),
        )
        for s in funcs
    ]
    sized.sort(key=lambda c: c.lines, reverse=True)
    complex_functions = tuple(sized[:top_n])

    reachable = _reachable_from_entries(pm)
    all_func_names = {s.name for s in funcs}
    unreachable = tuple(sorted(all_func_names - reachable))

    # II-1 / WP1: dangerous calls located via the authoritative CallSiteRef
    # set (AST call facts first, call-graph fallback). sink_sites is a
    # compatibility adapter derived from them.
    call_sites = extract_call_sites(
        pm, {s.name for s in DANGEROUS_SINKS}
    )
    sink_sites = _sink_sites_from_calls(pm, call_sites)
    sink_names = {cs.resolved_callee for cs in call_sites}

    # II-2: which sinks are reachable but not yet covered.
    # ``covered=None`` (unknown) must NOT be rewritten to an empty set: that
    # would claim every reachable sink was "never called". classify keeps the
    # unknown state and emits no ``reachable_uncalled`` claims.
    classified = classify_reachable(pm, sink_names, covered=covered)

    # Focus targets: high-complexity functions that are reachable but not covered.
    if covered is None:
        # Coverage unknown: emit reachability guidance only; do NOT claim
        # "not covered". focus_targets keep the reachable complex functions
        # as aim points, and coverage_unknown records the honest state.
        focus_targets = tuple(
            c for c in complex_functions if c.name in reachable
        )
    else:
        focus_targets = tuple(
            c for c in complex_functions
            if c.name in reachable and c.name not in covered
        )

    return CoverageProfile(
        complex_functions=complex_functions,
        reachable_functions=tuple(sorted(reachable)),
        unreachable_functions=unreachable,
        sink_sites=sink_sites,
        call_sites=call_sites,
        reachable_uncalled_sinks=tuple(classified["reachable_uncalled"]),
        focus_targets=focus_targets,
        suggested_dictionary=_BASE_DICTIONARY,
        coverage_unknown=covered is None,
        truncated=bool(classified.get("truncated")),
    )
