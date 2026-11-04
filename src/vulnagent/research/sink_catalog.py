"""Stage II-1: dangerous sink catalog (roadmap §3 II-1).

The ProgramMap records every *symbol* and the *call graph*. It does NOT record
call sites — and neither does it do alias / data-flow analysis. This module is
the first rung of the "sights on target" ladder: it turns the dangerous-call
families already encoded in ``variant_query``/``root_cause`` into a structured
sink catalog, then locates every sink inside the ProgramMap so the reachability
analyst (II-2) knows *which sinks to aim at*.

Sink tiers (AUD-15 §2.3) rank the hazard of a sink, highest first:
``write`` > ``exec`` > ``leak`` > ``read``. A tier only states *what kind of
hazard* the call site can express; it is a lead surface, never a vuln verdict.
``arg_index`` keeps its original meaning (the length/buffer argument); the
attacker-relevant argument is declared separately by ``danger_arg_index``
because they differ (``memcpy`` length is arg 2 while the written buffer is
arg 0).
"""

from __future__ import annotations

from dataclasses import dataclass

from vulnagent.research.program_model import ProgramMap, SymbolRef

__all__ = [
    "Sink",
    "SinkSite",
    "DANGEROUS_SINKS",
    "SINK_BY_NAME",
    "SINK_TIER_ORDER",
    "scan_sinks",
]

#: Hazard ranking, highest first. Sorting/priority MUST use this order; a
#: lower tier never drops a candidate on its own.
SINK_TIER_ORDER: tuple[str, ...] = ("write", "exec", "leak", "read")


@dataclass(frozen=True, slots=True)
class Sink:
    """One dangerous-call shape, with the argument index that is attacker-relevant."""

    name: str
    kind: str  # str_write | memcpy | fmt | alloc | free | exec | path | privilege
    arg_index: int  # 0-based index of the length/buffer argument
    cwe: str
    needs_length_check: bool
    #: Hazard tier (see :data:`SINK_TIER_ORDER`). Explicit on every entry so a
    #: default can never silently pull ``printf`` into the lead surface.
    tier: str = "write"
    #: Fine-grained sub-kind consumed by the taint stage (e.g. ``memcpy_dst``).
    subtype: str = ""
    #: 0-based index of the attacker-controlled argument. ``None`` when the
    #: call carries no single relevant argument.
    danger_arg_index: int | None = None
    #: Argument shape: ``"call"`` for fixed positions, ``"varargs"`` when every
    #: argument from ``danger_arg_index`` onwards is attacker-relevant
    #: (``scanf`` outputs, ``exec*`` argv, ``printf`` family).
    pattern: str = "call"


#: Dangerous call -> structured sink (reuses the family already curated).
#: The first 16 entries keep their original position and argument semantics;
#: AUD-15 only appends exec/path/privilege/leak families at the tail.
DANGEROUS_SINKS: tuple[Sink, ...] = (
    Sink("strcpy", "str_write", 0, "CWE-120", True,
         tier="write", subtype="str_write", danger_arg_index=0),
    Sink("strcat", "str_write", 0, "CWE-120", True,
         tier="write", subtype="str_write", danger_arg_index=0),
    Sink("sprintf", "str_write", 0, "CWE-120", True,
         tier="write", subtype="str_write", danger_arg_index=0),
    Sink("vsprintf", "str_write", 0, "CWE-120", True,
         tier="write", subtype="str_write", danger_arg_index=0),
    Sink("gets", "str_write", 0, "CWE-120", True,
         tier="write", subtype="str_write", danger_arg_index=0),
    Sink("scanf", "str_write", 0, "CWE-120", True,
         tier="write", subtype="str_write", danger_arg_index=1, pattern="varargs"),
    Sink("sscanf", "str_write", 0, "CWE-120", True,
         tier="write", subtype="str_write", danger_arg_index=2, pattern="varargs"),
    Sink("memcpy", "memcpy", 2, "CWE-119", True,
         tier="write", subtype="memcpy_dst", danger_arg_index=0),
    Sink("memmove", "memcpy", 2, "CWE-119", True,
         tier="write", subtype="memcpy_dst", danger_arg_index=0),
    Sink("bcopy", "memcpy", 2, "CWE-119", True,
         tier="write", subtype="memcpy_dst", danger_arg_index=0),
    Sink("printf", "fmt", 0, "CWE-134", False,
         tier="leak", subtype="format_string", danger_arg_index=0, pattern="varargs"),
    Sink("fprintf", "fmt", 1, "CWE-134", False,
         tier="leak", subtype="format_string", danger_arg_index=1, pattern="varargs"),
    Sink("malloc", "alloc", 0, "CWE-190", True,
         tier="write", subtype="alloc_size", danger_arg_index=0),
    Sink("calloc", "alloc", 1, "CWE-190", True,
         tier="write", subtype="alloc_size", danger_arg_index=1),
    Sink("realloc", "alloc", 1, "CWE-190", True,
         tier="write", subtype="alloc_size", danger_arg_index=1),
    Sink("free", "free", 0, "CWE-415", False,
         tier="write", subtype="free_operation", danger_arg_index=0),
    # --- AUD-15 append: exec (command execution) ---
    Sink("system", "exec", 0, "CWE-78", False,
         tier="exec", subtype="command_exec", danger_arg_index=0),
    Sink("popen", "exec", 0, "CWE-78", False,
         tier="exec", subtype="command_exec", danger_arg_index=0, pattern="varargs"),
    Sink("execl", "exec", 0, "CWE-78", False,
         tier="exec", subtype="command_exec", danger_arg_index=0, pattern="varargs"),
    Sink("execlp", "exec", 0, "CWE-78", False,
         tier="exec", subtype="command_exec", danger_arg_index=0, pattern="varargs"),
    Sink("execle", "exec", 0, "CWE-78", False,
         tier="exec", subtype="command_exec", danger_arg_index=0, pattern="varargs"),
    Sink("execv", "exec", 0, "CWE-78", False,
         tier="exec", subtype="command_exec", danger_arg_index=0),
    Sink("execvp", "exec", 0, "CWE-78", False,
         tier="exec", subtype="command_exec", danger_arg_index=0),
    Sink("execve", "exec", 0, "CWE-78", False,
         tier="exec", subtype="command_exec", danger_arg_index=0),
    # --- AUD-15 append: exec (path traversal) ---
    Sink("fopen", "path", 0, "CWE-22", False,
         tier="exec", subtype="path_traversal", danger_arg_index=0),
    Sink("open", "path", 0, "CWE-22", False,
         tier="exec", subtype="path_traversal", danger_arg_index=0),
    Sink("unlink", "path", 0, "CWE-22", False,
         tier="exec", subtype="path_traversal", danger_arg_index=0),
    Sink("rename", "path", 0, "CWE-22", False,
         tier="exec", subtype="path_traversal", danger_arg_index=0),
    Sink("remove", "path", 0, "CWE-22", False,
         tier="exec", subtype="path_traversal", danger_arg_index=0),
    Sink("chdir", "path", 0, "CWE-22", False,
         tier="exec", subtype="path_traversal", danger_arg_index=0),
    # --- AUD-15 append: exec (privilege change) ---
    Sink("chmod", "privilege", 0, "CWE-732", False,
         tier="exec", subtype="privilege_change", danger_arg_index=0),
    Sink("fchmod", "privilege", 0, "CWE-732", False,
         tier="exec", subtype="privilege_change", danger_arg_index=0),
    Sink("chown", "privilege", 0, "CWE-59", False,
         tier="exec", subtype="privilege_change", danger_arg_index=0),
    Sink("fchown", "privilege", 0, "CWE-59", False,
         tier="exec", subtype="privilege_change", danger_arg_index=0),
    # --- AUD-15 append: leak (information disclosure) ---
    Sink("vfprintf", "fmt", 1, "CWE-134", False,
         tier="leak", subtype="format_string", danger_arg_index=1, pattern="varargs"),
    Sink("syslog", "fmt", 1, "CWE-134", False,
         tier="leak", subtype="format_string", danger_arg_index=1, pattern="varargs"),
)

SINK_BY_NAME: dict[str, Sink] = {s.name: s for s in DANGEROUS_SINKS}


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
        if name in SINK_BY_NAME and name not in seen:
            seen.add(name)
            sites.append(SinkSite(sink=SINK_BY_NAME[name], location=sym))
    return tuple(sites)
