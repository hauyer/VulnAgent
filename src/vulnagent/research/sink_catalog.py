"""Stage II-1: dangerous sink catalog (roadmap §3 II-1).

The ProgramMap records every *symbol* and the *call graph*. It does NOT record
call sites — and neither does it do alias / data-flow analysis. This module is
the first rung of the "sights on target" ladder: it turns the dangerous-call
families already encoded in ``variant_query``/``root_cause`` into a structured
sink catalog, then locates every sink inside the ProgramMap so the reachability
analyst (II-2) knows *which sinks to aim at*.

Honesty boundary: because ProgramMap is function-granular (no call-site AST),
a ``SinkSite`` binds a sink to the function symbol where the dangerous call
lives, not to a precise call statement. That is documented and never
overclaimed.
"""

from __future__ import annotations

from dataclasses import dataclass

from vulnagent.research.program_model import ProgramMap, SymbolRef

__all__ = ["Sink", "SinkSite", "DANGEROUS_SINKS", "scan_sinks"]


@dataclass(frozen=True, slots=True)
class Sink:
    """One dangerous-call shape, with the argument index that is attacker-relevant."""

    name: str
    kind: str  # str_write | memcpy | fmt | alloc | free
    arg_index: int  # 0-based index of the length/buffer argument
    cwe: str
    needs_length_check: bool


#: Dangerous call -> structured sink (reuses the family already curated).
DANGEROUS_SINKS: tuple[Sink, ...] = (
    Sink("strcpy", "str_write", 0, "CWE-120", True),
    Sink("strcat", "str_write", 0, "CWE-120", True),
    Sink("sprintf", "str_write", 0, "CWE-120", True),
    Sink("vsprintf", "str_write", 0, "CWE-120", True),
    Sink("gets", "str_write", 0, "CWE-120", True),
    Sink("scanf", "str_write", 0, "CWE-120", True),
    Sink("sscanf", "str_write", 0, "CWE-120", True),
    Sink("memcpy", "memcpy", 2, "CWE-119", True),
    Sink("memmove", "memcpy", 2, "CWE-119", True),
    Sink("bcopy", "memcpy", 2, "CWE-119", True),
    Sink("printf", "fmt", 0, "CWE-134", False),
    Sink("fprintf", "fmt", 1, "CWE-134", False),
    Sink("malloc", "alloc", 0, "CWE-190", True),
    Sink("calloc", "alloc", 1, "CWE-190", True),
    Sink("realloc", "alloc", 1, "CWE-190", True),
    Sink("free", "free", 0, "CWE-415", False),
)

_SINK_BY_NAME = {s.name: s for s in DANGEROUS_SINKS}


@dataclass(frozen=True, slots=True)
class SinkSite:
    """One sink located in the program (bound to the enclosing function symbol)."""

    sink: Sink
    location: SymbolRef


def scan_sinks(program_map: ProgramMap) -> tuple[SinkSite, ...]:
    """Locate every dangerous sink in the program map.

    Walks the function symbols; any function whose *name* matches a dangerous
    call is recorded as a SinkSite bound to that symbol (file + sha256 + line
    range). Because we lack call-site AST, this is the function-level
    approximation the reachability analyst consumes.
    """
    sites: list[SinkSite] = []
    seen: set[str] = set()
    for sym in program_map.symbols:
        name = sym.name or ""
        if name in _SINK_BY_NAME and name not in seen:
            seen.add(name)
            sites.append(SinkSite(sink=_SINK_BY_NAME[name], location=sym))
    return tuple(sites)
