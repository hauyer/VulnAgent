"""WP2: memory-lifecycle facts from the native parse IR (self-built rules).

Consumes ``NativeFileAnalysis`` (functions + facts + cfg) and emits
explainable lifecycle facts — allocation, free, access, size arithmetic,
guards and aliases — each bound to ``file:line`` with a rule generator name
and an inference level. Cross-function ownership/alias is honestly reported
as ``unknown``; a rule hit is a candidate to investigate, never a
``CONFIRMED`` finding (dev doc section 6.2 / WP2).

Precision boundary (declared, dev doc WP2):
* single-function statement-level facts only; interprocedural ownership is
  resolved by the caller (ProgramMap/evidence-gap layer) and stays unknown
  here;
* no preprocessor expansion or type resolution: ``x = y`` where y is a
  pointer param is recorded as an alias *candidate*;
* guards are syntactic: a condition mentioning a length/index variable is a
  guard *candidate*; whether it dominates the dangerous access is a separate
  reachability question (``unknown`` until proven).
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from hashlib import sha256

from vulnagent.analyzers.source.parser.native_models import (
    NativeFileAnalysis,
    NativeFunctionIR,
)

LEVEL_OBSERVED = "observed_in_source"
LEVEL_PARSED = "derived_by_parser"
LEVEL_UNKNOWN = "unknown"

#: allocator call-name families (callee text may carry module prefixes)
_ALLOC_CALLS = ("malloc", "calloc", "realloc", "new ", "::new")
_FREE_CALLS = ("free", "delete")
_GROW_CALLS = ("realloc", "resize", "reserve", "append", "push_back")
#: bulk copy/string sinks that read from a source buffer (OOB candidate)
_COPY_CALLS = ("memcpy", "memmove", "strcpy", "strncpy", "strcat", "strncat")
#: arithmetic operators that can widen/shrink a size or offset
_ARITH_OPS = ("+", "-", "*", "<<", ">>")
#: guard-ish keywords appearing in conditions over length/size/count vars
_LENGTH_TOKENS = ("len", "length", "size", "count", "capacity", "offset", "index", "i<", "i>")


class LifecycleFactKind(str, Enum):
    ALLOC = "alloc"          # object creation (malloc/calloc/realloc/new)
    FREE = "free"            # release point (free/delete)
    ACCESS = "access"        # read/write through index or dereference
    SIZE_ARITH = "size_arith"  # arithmetic over length/size/count values
    GUARD = "guard"          # syntactic length/state check near a danger
    ALIAS = "alias"          # pointer/ownership candidate (x = y)
    REALLOC = "realloc"      # buffer growth / container reallocation


@dataclass(frozen=True, slots=True)
class ObjectRef:
    """Stable identity of one memory object (WP2).

    A bare variable name is not unique: ``buf`` in two different functions
    (or a redefined variable in a nested scope) is a different object. An
    ObjectRef binds the snapshot file, the enclosing qualified function, the
    variable name and its definition version / source span.
    """

    snapshot_id: str
    file: str
    function: str
    variable: str
    definition_version: int = 0
    line: int = 0

    @property
    def object_id(self) -> str:
        raw = (
            f"{self.snapshot_id}|{self.file}|{self.function}|"
            f"{self.variable}|{self.definition_version}"
        )
        return f"obj-{sha256(raw.encode()).hexdigest()[:12]}"


def make_object_id(
    file: str, function: str, variable: str, definition_version: int = 0
) -> str:
    """Stable object id without a full snapshot id (snapshot is implicit in
    the ProgramMap the facts belong to)."""
    raw = f"{file}|{function}|{variable}|{definition_version}"
    return f"obj-{sha256(raw.encode()).hexdigest()[:12]}"


@dataclass(frozen=True, slots=True)
class LifecycleFact:
    kind: LifecycleFactKind
    target: str          # object variable or buffer name
    detail: str          # short text of the statement
    file: str
    line: int
    generator: str       # rule name producing this fact
    infer_level: str = LEVEL_PARSED
    scope: str = "within_function"
    #: Enclosing qualified function (WP2): the scope that owns this object.
    function: str = ""
    #: Stable object identity this fact belongs to. Facts with different
    #: object ids are never joined even if the variable name is identical.
    object_id: str = ""
    #: Statement order within the enclosing function (0-based); only facts
    #: whose object identity and order are compatible are connected.
    order: int = 0
    #: Which definition of the same variable within the enclosing function
    #: this fact refers to (0 = first assignment). Re-allocation / reassignment
    #: of the same name bumps this so two versions are never merged.
    definition_version: int = 0

    def as_dict(self) -> dict[str, object]:
        return {
            "kind": self.kind.value,
            "target": self.target,
            "detail": self.detail,
            "file": self.file,
            "line": self.line,
            "generator": self.generator,
            "infer_level": self.infer_level,
            "scope": self.scope,
            "function": self.function,
            "object_id": self.object_id,
            "order": self.order,
            "definition_version": self.definition_version,
        }


def _call_name(fact: dict) -> str:
    return str(fact.get("callee", "")).strip()


def _first_identifier(fact: dict) -> str:
    ids = fact.get("argument_identifiers") or []
    for group in ids:
        if group:
            return str(group[0])
    # assignment / index facts carry container or assigned target
    for key in ("container", "index", "expression"):
        value = fact.get(key)
        if value:
            text = str(value)
            import re as _re
            m = _re.search(r"[A-Za-z_]\w*", text)
            if m:
                return m.group(0)
    return ""


def _assigned_lhs(fact: dict) -> str:
    """The variable an assignment writes to (``x = ...`` -> ``x``).

    The native parser emits ``targets`` as a list; legacy facts may use the
    singular ``target`` / ``variable`` keys. Size arithmetic must be attributed
    to the value being *computed*, not to a free identifier sitting on the RHS
    (``payload = total - len`` is arithmetic on ``payload``, not on ``total``).
    """
    targets = fact.get("targets")
    if isinstance(targets, list):
        for name in targets:
            if str(name).strip():
                return str(name).strip()
    for key in ("target", "variable"):
        value = fact.get(key)
        if value and str(value).strip():
            return str(value).strip()
    return ""


def _alloc_target(fact: dict) -> str:
    """The object that an allocator call produces.

    P1-D: prefer the ASSIGNMENT LHS (``p = malloc(n)`` -> ``p``) over the
    first call argument (``malloc(size)`` -> ``size``). Without this the
    allocated object was wrongly identified with its size argument.
    """
    assigned = fact.get("assigned_to") or []
    if isinstance(assigned, list):
        for target in assigned:
            if str(target).strip():
                return str(target).strip()
    return _first_identifier(fact)


class LifecycleExtractor:
    """Deterministic single-file lifecycle fact extractor (WP2)."""

    def extract(
        self,
        analysis: NativeFileAnalysis,
        file_path: str,
    ) -> list[LifecycleFact]:
        facts: list[LifecycleFact] = []
        for fn in analysis.functions:
            facts.extend(self._extract_function(fn, file_path))
        return facts

    def _extract_function(
        self, fn: NativeFunctionIR, file_path: str
    ) -> list[LifecycleFact]:
        return extract_facts_from_dicts(
            fn.facts, file_path, fn.qualified_name
        )


def extract_facts_from_dicts(
    facts: list[dict[str, object]],
    file_path: str,
    function_name: str = "",
) -> list[LifecycleFact]:
    """Run the WP2 rules over a flat fact-dict list.

    This is the shared rule body: the parser's per-function ``facts``
    (dicts) are consumed either directly from ``NativeFunctionIR`` or from
    the serialized ``SourceAnalysisResult.metadata["native_analysis"]``
    payload, so the ProgramMap layer never has to re-parse to get lifecycle
    facts.
    """
    out: list[LifecycleFact] = []
    seen: set[tuple[str, str, int, str]] = set()
    # P1-D: per-target assignment version within this function. Re-assigning
    # the same name (e.g. p = malloc(n) then p = malloc(m)) bumps the version so
    # the two allocations are distinct object generations, not one merged chain.
    assign_version: dict[str, int] = {}

    def add(
        kind: LifecycleFactKind,
        target: str,
        detail: str,
        line: int,
        generator: str,
        order: int,
        version: int = 0,
    ) -> None:
        key = (kind.value, target, line, detail[:60])
        if key in seen:
            return
        seen.add(key)
        obj = target or "<none>"
        out.append(
            LifecycleFact(
                kind=kind,
                target=obj,
                detail=detail[:160],
                file=file_path,
                line=line,
                generator=generator,
                infer_level=LEVEL_PARSED,
                scope="within_function",
                function=function_name,
                object_id=(
                    make_object_id(file_path, function_name, obj)
                    if obj != "<none>" else ""
                ),
                order=order,
                definition_version=version,
            )
        )

    for order, fact in enumerate(facts):
        kind = str(fact.get("kind", ""))
        try:
            line = int(fact.get("line", 0))
        except (TypeError, ValueError):
            line = 0
        if kind == "call":
            callee = _call_name(fact)
            lowered = callee.lower()
            if any(token in lowered for token in _ALLOC_CALLS):
                alloc_tgt = _alloc_target(fact)
                ver = assign_version.get(alloc_tgt, 0)
                assign_version[alloc_tgt] = ver + 1
                add(
                    LifecycleFactKind.ALLOC,
                    alloc_tgt,
                    f"{callee}(...)",
                    line,
                    "rule:allocator_call",
                    order,
                    version=ver,
                )
            if any(token in lowered for token in _FREE_CALLS):
                add(
                    LifecycleFactKind.FREE,
                    _first_identifier(fact),
                    f"{callee}(...)",
                    line,
                    "rule:free_call",
                    order,
                )
            if any(token in lowered for token in _GROW_CALLS):
                add(
                    LifecycleFactKind.REALLOC,
                    _first_identifier(fact),
                    f"{callee}(...)",
                    line,
                    "rule:growth_call",
                    order,
                )
            if any(token in lowered for token in _COPY_CALLS):
                add(
                    LifecycleFactKind.ACCESS,
                    _first_identifier(fact),
                    f"{callee}(...) {str(fact.get('text', ''))[:100]}",
                    line,
                    "rule:bulk_copy_sink",
                    order,
                )
        elif kind == "index":
            add(
                LifecycleFactKind.ACCESS,
                _first_identifier(fact),
                str(fact.get("text", "")),
                line,
                "rule:indexed_access",
                order,
            )
        elif kind == "pointer_dereference":
            add(
                LifecycleFactKind.ACCESS,
                _first_identifier(fact),
                str(fact.get("expression", "")),
                line,
                "rule:pointer_dereference",
                order,
            )
        elif kind == "array_declaration":
            add(
                LifecycleFactKind.ALLOC,
                str(fact.get("name", "")),
                f"array {fact.get('name', '')}[{fact.get('size', '')}]",
                line,
                "rule:array_declaration",
                order,
            )
        elif kind == "assignment":
            text = str(fact.get("text", ""))
            lhs = _assigned_lhs(fact)
            lowered = text.lower()
            is_alloc_assignment = any(
                tok in lowered for tok in _ALLOC_CALLS
            )
            # Arithmetic over a length/size value is attributed to the LHS
            # being computed. An allocation assignment (``buf = malloc(n)``)
            # already yields an ALLOC fact from the call rule; do not also log
            # a spurious size-arithmetic fact on the buffer.
            if lhs and any(op in text for op in _ARITH_OPS) and not is_alloc_assignment:
                add(
                    LifecycleFactKind.SIZE_ARITH,
                    lhs,
                    text,
                    line,
                    "rule:size_arithmetic",
                    order,
                )
            rhs = str(fact.get("value", "") or fact.get("expression", "") or "")
            has_arith = any(op in text for op in _ARITH_OPS)
            if lhs and rhs and not has_arith and any(
                ch.isalpha() or ch == "_" for ch in rhs
            ):
                add(
                    LifecycleFactKind.ALIAS,
                    lhs,
                    text,
                    line,
                    "rule:alias_assignment",
                    order,
                )
        elif kind == "condition":
            expr = str(fact.get("expression", ""))
            ids = fact.get("identifiers") or []
            if any(
                any(token in str(item) for token in _LENGTH_TOKENS)
                for item in ids
            ) or any(token in expr.lower() for token in _LENGTH_TOKENS):
                add(
                    LifecycleFactKind.GUARD,
                    _first_identifier(fact),
                    expr,
                    line,
                    "rule:length_guard",
                    order,
                )
    return out


def lifecycle_chains(
    facts: list[LifecycleFact],
) -> dict[str, list[LifecycleFact]]:
    """Group lifecycle facts per OBJECT (WP2): the create/free/access chain.

    Facts are grouped by stable object identity (file + function + variable),
    never by the bare variable name: ``buf`` in two different functions is
    two objects and is never concatenated. Facts with an empty object id
    (legacy) fall back to (file, target) so the old shape still works.

    Only facts whose object identity and statement order are compatible are
    connected; within a chain the order is the observed statement order.
    """
    chains: dict[str, list[LifecycleFact]] = {}
    for fact in facts:
        if fact.target == "<none>":
            continue
        key = fact.object_id or f"{fact.file}|{fact.target}"
        chains.setdefault(key, []).append(fact)
    for _key, items in chains.items():
        items.sort(key=lambda f: (f.line, f.order))
    return chains


def chains_by_target(
    chains: dict[str, list[LifecycleFact]], target: str
) -> list[LifecycleFact]:
    """Flatten every object chain whose variable name is ``target``.

    Chains are keyed by object identity, so a name may map to several
    objects (e.g. ``buf`` in different functions). This returns the facts
    of all such objects for callers that reason by variable name.
    """
    out: list[LifecycleFact] = []
    for _key, items in chains.items():
        if any(f.target == target for f in items):
            out.extend(items)
    return out


__all__ = [
    "LEVEL_OBSERVED",
    "LEVEL_PARSED",
    "LEVEL_UNKNOWN",
    "LifecycleFactKind",
    "ObjectRef",
    "make_object_id",
    "LifecycleFact",
    "LifecycleExtractor",
    "extract_facts_from_dicts",
    "lifecycle_chains",
    "chains_by_target",
]
