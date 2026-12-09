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
``arg_index`` keeps its original meaning (the length/buffer argument).

D-6 (2026-11-04): ``danger_arg_indices`` is the ONLY authority for *which
arguments* are attacker-relevant. ``kind``/``pattern`` are classification labels
(function family / call shape) and never carry argument-position semantics.
``danger_arg_index`` remains as a read-only legacy view of the first entry.
"""

from __future__ import annotations

from dataclasses import dataclass

from vulnagent.research.program_model import ProgramMap, SymbolRef

__all__ = [
    "Sink",
    "SinkSite",
    "DANGEROUS_SINKS",
    "SINK_BY_NAME",
    "JS_TS_SINKS",
    "JS_TS_SINK_BY_NAME",
    "SINK_TIER_ORDER",
    "ARRAY_INDEX_WRITE",
    "ARRAY_INDEX_READ",
    "USE_AFTER_FREE",
    "js_ts_sink_patterns",
    "scan_sinks",
]

#: Subtype for an indexed store (``buf[i] = tainted``). It is a *shape* label
#: under the existing ``write`` tier, not a call name: it never enters
#: :data:`DANGEROUS_SINKS` and never becomes a second authority. The taint stage
#: selects it from ``write_targets`` (an index expression must exist), never
#: from a function name.
ARRAY_INDEX_WRITE = "array_index_write"

#: Subtype for an indexed load (``t = buf[i]`` / ``while (p[-1])``). Mirrors
#: :data:`ARRAY_INDEX_WRITE` as a *shape* label, but under the ``read`` tier
#: (CWE-125). It never enters :data:`DANGEROUS_SINKS` and never becomes a
#: second authority; the taint stage selects it from a parser index fact whose
#: role is ``load`` plus a tainted container base or index, never from a name.
ARRAY_INDEX_READ = "array_index_read"

#: Subtype for a same-function ``free(p)`` followed by a ``p->f`` / ``*p``
#: access. Like :data:`ARRAY_INDEX_WRITE` it is a *shape* label under the
#: existing ``write`` tier, selected from fact order and write-target shape;
#: it never enters :data:`DANGEROUS_SINKS` and never becomes a second authority.
USE_AFTER_FREE = "use_after_free"

#: Hazard ranking, highest first. Sorting/priority MUST use this order; a
#: lower tier never drops a candidate on its own.
SINK_TIER_ORDER: tuple[str, ...] = ("write", "exec", "leak", "read")


@dataclass(frozen=True, slots=True)
class Sink:
    """One dangerous-call shape, with the authoritative attacker-relevant args."""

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
    #: Authoritative attacker-relevant argument positions (D-6). ``kind`` and
    #: ``pattern`` never select arguments; they only classify the family and
    #: the call shape. For ``pattern="varargs"`` the first entry is the start
    #: anchor and every argument from it onwards is attacker-relevant.
    danger_arg_indices: tuple[int, ...] = ()
    #: Call shape label: ``"call"`` for a closed argument list, ``"varargs"``
    #: when the dangerous set is open-ended (``scanf`` outputs, ``exec*``).
    pattern: str = "call"

    @property
    def danger_arg_index(self) -> int | None:
        """Legacy single-value view: first authoritative index, else ``None``."""
        return self.danger_arg_indices[0] if self.danger_arg_indices else None


#: Dangerous call -> structured sink (reuses the family already curated).
#: The first 16 entries keep their original position and argument semantics;
#: AUD-15 only appends exec/path/privilege/leak families at the tail.
DANGEROUS_SINKS: tuple[Sink, ...] = (
    Sink("strcpy", "str_write", 0, "CWE-120", True,
         tier="write", subtype="str_write", danger_arg_indices=(0,)),
    Sink("strcat", "str_write", 0, "CWE-120", True,
         tier="write", subtype="str_write", danger_arg_indices=(0,)),
    Sink("sprintf", "str_write", 0, "CWE-120", True,
         tier="write", subtype="str_write", danger_arg_indices=(0,)),
    Sink("vsprintf", "str_write", 0, "CWE-120", True,
         tier="write", subtype="str_write", danger_arg_indices=(0,)),
    Sink("gets", "str_write", 0, "CWE-120", True,
         tier="write", subtype="str_write", danger_arg_indices=(0,)),
    Sink("scanf", "str_write", 0, "CWE-120", True,
         tier="write", subtype="str_write", danger_arg_indices=(1,),
         pattern="varargs"),
    Sink("sscanf", "str_write", 0, "CWE-120", True,
         tier="write", subtype="str_write", danger_arg_indices=(2,),
         pattern="varargs"),
    Sink("memcpy", "memcpy", 2, "CWE-119", True,
         tier="write", subtype="memcpy_dst", danger_arg_indices=(0, 1)),
    Sink("memmove", "memcpy", 2, "CWE-119", True,
         tier="write", subtype="memcpy_dst", danger_arg_indices=(0, 1)),
    Sink("bcopy", "memcpy", 2, "CWE-119", True,
         tier="write", subtype="memcpy_dst", danger_arg_indices=(0, 1)),
    Sink("printf", "fmt", 0, "CWE-134", False,
         tier="leak", subtype="format_string", danger_arg_indices=(0,)),
    Sink("fprintf", "fmt", 1, "CWE-134", False,
         tier="leak", subtype="format_string", danger_arg_indices=(1,)),
    Sink("malloc", "alloc", 0, "CWE-190", True,
         tier="write", subtype="alloc_size", danger_arg_indices=(0,)),
    Sink("calloc", "alloc", 1, "CWE-190", True,
         tier="write", subtype="alloc_size", danger_arg_indices=(1,)),
    Sink("realloc", "alloc", 1, "CWE-190", True,
         tier="write", subtype="alloc_size", danger_arg_indices=(1,)),
    Sink("free", "free", 0, "CWE-415", False,
         tier="write", subtype="free_operation", danger_arg_indices=(0,)),
    # --- AUD-15 append: exec (command execution) ---
    Sink("system", "exec", 0, "CWE-78", False,
         tier="exec", subtype="command_exec", danger_arg_indices=(0,)),
    Sink("popen", "exec", 0, "CWE-78", False,
         tier="exec", subtype="command_exec", danger_arg_indices=(0,)),
    Sink("execl", "exec", 0, "CWE-78", False,
         tier="exec", subtype="command_exec", danger_arg_indices=(0,),
         pattern="varargs"),
    Sink("execlp", "exec", 0, "CWE-78", False,
         tier="exec", subtype="command_exec", danger_arg_indices=(0,),
         pattern="varargs"),
    Sink("execle", "exec", 0, "CWE-78", False,
         tier="exec", subtype="command_exec", danger_arg_indices=(0,),
         pattern="varargs"),
    Sink("execv", "exec", 0, "CWE-78", False,
         tier="exec", subtype="command_exec", danger_arg_indices=(0, 1)),
    Sink("execvp", "exec", 0, "CWE-78", False,
         tier="exec", subtype="command_exec", danger_arg_indices=(0, 1)),
    Sink("execve", "exec", 0, "CWE-78", False,
         tier="exec", subtype="command_exec", danger_arg_indices=(0, 1, 2)),
    # --- AUD-15 append: exec (path traversal) ---
    Sink("fopen", "path", 0, "CWE-22", False,
         tier="exec", subtype="path_traversal", danger_arg_indices=(0,)),
    Sink("open", "path", 0, "CWE-22", False,
         tier="exec", subtype="path_traversal", danger_arg_indices=(0,)),
    Sink("unlink", "path", 0, "CWE-22", False,
         tier="exec", subtype="path_traversal", danger_arg_indices=(0,)),
    Sink("rename", "path", 0, "CWE-22", False,
         tier="exec", subtype="path_traversal", danger_arg_indices=(0, 1)),
    Sink("remove", "path", 0, "CWE-22", False,
         tier="exec", subtype="path_traversal", danger_arg_indices=(0,)),
    Sink("chdir", "path", 0, "CWE-22", False,
         tier="exec", subtype="path_traversal", danger_arg_indices=(0,)),
    # --- AUD-15 append: exec (privilege change) ---
    Sink("chmod", "privilege", 0, "CWE-732", False,
         tier="exec", subtype="privilege_change", danger_arg_indices=(0, 1)),
    Sink("fchmod", "privilege", 0, "CWE-732", False,
         tier="exec", subtype="privilege_change", danger_arg_indices=(1,)),
    Sink("chown", "privilege", 0, "CWE-59", False,
         tier="exec", subtype="privilege_change", danger_arg_indices=(0, 1, 2)),
    Sink("fchown", "privilege", 0, "CWE-59", False,
         tier="exec", subtype="privilege_change", danger_arg_indices=(1, 2)),
    # --- AUD-15 append: leak (information disclosure) ---
    Sink("vfprintf", "fmt", 1, "CWE-134", False,
         tier="leak", subtype="format_string", danger_arg_indices=(1,)),
    Sink("syslog", "fmt", 1, "CWE-134", False,
         tier="leak", subtype="format_string", danger_arg_indices=(1,)),
    # --- AUD-20 append: read (out-of-bounds read, CWE-125) ---
    # Closed family: named callees that read pointer arguments and perform no
    # write to caller memory. Writers (``strncpy``/``memcpy``) stay in the
    # write families above and are never duplicated here.
    Sink("strlen", "read", 0, "CWE-125", False,
         tier="read", subtype="lib_read", danger_arg_indices=(0,)),
    Sink("strnlen", "read", 0, "CWE-125", False,
         tier="read", subtype="lib_read", danger_arg_indices=(0,)),
    Sink("strcmp", "read", 0, "CWE-125", False,
         tier="read", subtype="lib_read", danger_arg_indices=(0, 1)),
    Sink("strncmp", "read", 0, "CWE-125", False,
         tier="read", subtype="lib_read", danger_arg_indices=(0, 1)),
    Sink("memcmp", "read", 0, "CWE-125", False,
         tier="read", subtype="lib_read", danger_arg_indices=(0, 1)),
    Sink("memchr", "read", 0, "CWE-125", False,
         tier="read", subtype="lib_read", danger_arg_indices=(0, 1)),
    Sink("strchr", "read", 0, "CWE-125", False,
         tier="read", subtype="lib_read", danger_arg_indices=(0,)),
    Sink("strrchr", "read", 0, "CWE-125", False,
         tier="read", subtype="lib_read", danger_arg_indices=(0,)),
    Sink("strstr", "read", 0, "CWE-125", False,
         tier="read", subtype="lib_read", danger_arg_indices=(0, 1)),
)

SINK_BY_NAME: dict[str, Sink] = {s.name: s for s in DANGEROUS_SINKS}


def _js(
    name: str, family: str, tier: str, subtype: str, cwe: str,
    danger_arg_indices: tuple[int, ...] = (0,),
) -> Sink:
    """Build one JS/TS sink with the same shape as the C/C++ catalog."""

    return Sink(
        name, family, danger_arg_indices[0], cwe, False,
        tier=tier, subtype=subtype, danger_arg_indices=danger_arg_indices,
    )


#: JS/TS dangerous sinks, owned here so no caller keeps a private list.
#:
#: Kept separate from :data:`DANGEROUS_SINKS` on purpose. Those names are libc
#: symbols matched against ProgramMap symbols by :func:`scan_sinks`; a JS callee
#: such as ``execFile`` or ``render`` there would be a false positive, and the C
#: list (``strcpy``/``memcpy``) is useless to the JS/TS route slicer -- passing
#: it was why the slicer silently produced nothing on real TS repositories.
#:
#: ``arg_index`` / ``danger_arg_indices`` keep their meaning (which argument is
#: attacker-relevant). Matching is substring-based on the *callee text*
#: (``child_process.execFile``), so the bare method name is enough; that also
#: means ``query`` also matches ``querySelector`` -- acceptable for a clue
#: surface that never confirms a vulnerability.
JS_TS_SINKS: tuple[Sink, ...] = (
    # --- command execution (CWE-78) ---
    _js("exec", "js_exec", "exec", "command_exec", "CWE-78"),
    _js("execFile", "js_exec", "exec", "command_exec", "CWE-78"),
    _js("spawn", "js_exec", "exec", "command_exec", "CWE-78"),
    _js("fork", "js_exec", "exec", "command_exec", "CWE-78"),
    # --- filesystem (CWE-22 path traversal / CWE-73 file control) ---
    _js("readFile", "js_fs", "exec", "path_traversal", "CWE-22"),
    _js("writeFile", "js_fs", "write", "path_traversal", "CWE-22", (0, 1)),
    _js("appendFile", "js_fs", "write", "path_traversal", "CWE-22", (0, 1)),
    _js("createReadStream", "js_fs", "exec", "path_traversal", "CWE-22"),
    _js("createWriteStream", "js_fs", "write", "path_traversal", "CWE-22"),
    _js("unlink", "js_fs", "write", "path_traversal", "CWE-22"),
    _js("readdir", "js_fs", "exec", "path_traversal", "CWE-22"),
    _js("rmSync", "js_fs", "write", "path_traversal", "CWE-22"),
    _js("copyFile", "js_fs", "write", "path_traversal", "CWE-22", (0, 1)),
    _js("sendFile", "js_fs", "exec", "path_traversal", "CWE-22"),
    _js("openSync", "js_fs", "exec", "path_traversal", "CWE-22"),
    # --- network egress / SSRF (CWE-918) ---
    _js("fetch", "js_net", "leak", "server_side_request", "CWE-918"),
    _js("axios", "js_net", "leak", "server_side_request", "CWE-918"),
    _js("got", "js_net", "leak", "server_side_request", "CWE-918"),
    _js("http.request", "js_net", "leak", "server_side_request", "CWE-918"),
    _js("https.request", "js_net", "leak", "server_side_request", "CWE-918"),
    _js("http.get", "js_net", "leak", "server_side_request", "CWE-918"),
    _js("https.get", "js_net", "leak", "server_side_request", "CWE-918"),
    _js("net.connect", "js_net", "leak", "raw_socket", "CWE-918"),
    _js("net.createConnection", "js_net", "leak", "raw_socket", "CWE-918"),
    _js("dgram.createSocket", "js_net", "leak", "raw_socket", "CWE-918"),
    # --- dynamic code (CWE-95 / CWE-94) ---
    _js("eval", "js_eval", "exec", "dynamic_code", "CWE-95"),
    _js("Function", "js_eval", "exec", "dynamic_code", "CWE-95"),
    _js("vm.runInContext", "js_eval", "exec", "dynamic_code", "CWE-95"),
    _js("vm.runInNewContext", "js_eval", "exec", "dynamic_code", "CWE-95"),
    _js("vm.runInThisContext", "js_eval", "exec", "dynamic_code", "CWE-95"),
    _js("vm.compileFunction", "js_eval", "exec", "dynamic_code", "CWE-95"),
    # --- database (CWE-89) ---
    _js("query", "js_sql", "exec", "sql_injection", "CWE-89"),
    _js("execute", "js_sql", "exec", "sql_injection", "CWE-89"),
    _js("$queryRaw", "js_sql", "exec", "sql_injection", "CWE-89"),
    _js("$executeRaw", "js_sql", "exec", "sql_injection", "CWE-89"),
    _js("knex.raw", "js_sql", "exec", "sql_injection", "CWE-89"),
    _js("sequelize.query", "js_sql", "exec", "sql_injection", "CWE-89"),
    # --- response rendering (CWE-79 reflected/stored XSS) ---
    _js("render", "js_render", "leak", "template_render", "CWE-1336"),
    _js("renderFile", "js_render", "leak", "template_render", "CWE-1336"),
    _js("send", "js_render", "leak", "http_response", "CWE-79"),
    # --- insecure deserialization (CWE-502) ---
    _js("deserialize", "js_deser", "exec", "insecure_deserialize", "CWE-502"),
    _js("unserialize", "js_deser", "exec", "insecure_deserialize", "CWE-502"),
    _js("yaml.load", "js_deser", "exec", "insecure_deserialize", "CWE-502"),
)

JS_TS_SINK_BY_NAME: dict[str, Sink] = {s.name: s for s in JS_TS_SINKS}

#: The route slicer's helper truncates at 64 patterns; staying under it means
#: no sink family is silently dropped from the tail of the list.
_JS_TS_PATTERN_LIMIT = 48


def js_ts_sink_patterns(*, limit: int = _JS_TS_PATTERN_LIMIT) -> tuple[str, ...]:
    """Callee substrings the JS/TS route slicer should treat as sinks."""

    bounded = max(1, min(int(limit), _JS_TS_PATTERN_LIMIT))
    return tuple(sink.name for sink in JS_TS_SINKS[:bounded])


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
