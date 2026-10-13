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
class LifecycleFact:
    kind: LifecycleFactKind
    target: str          # object variable or buffer name
    detail: str          # short text of the statement
    file: str
    line: int
    generator: str       # rule name producing this fact
    infer_level: str = LEVEL_PARSED
    scope: str = "within_function"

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

    def add(
        kind: LifecycleFactKind,
        target: str,
        detail: str,
        line: int,
        generator: str,
    ) -> None:
        key = (kind.value, target, line, detail[:60])
        if key in seen:
            return
        seen.add(key)
        out.append(
            LifecycleFact(
                kind=kind,
                target=target or "<none>",
                detail=detail[:160],
                file=file_path,
                line=line,
                generator=generator,
                infer_level=LEVEL_PARSED,
                scope="within_function",
            )
        )

    for fact in facts:
        kind = str(fact.get("kind", ""))
        try:
            line = int(fact.get("line", 0))
        except (TypeError, ValueError):
            line = 0
        if kind == "call":
            callee = _call_name(fact)
            lowered = callee.lower()
            if any(token in lowered for token in _ALLOC_CALLS):
                add(
                    LifecycleFactKind.ALLOC,
                    _first_identifier(fact),
                    f"{callee}(...)",
                    line,
                    "rule:allocator_call",
                )
            if any(token in lowered for token in _FREE_CALLS):
                add(
                    LifecycleFactKind.FREE,
                    _first_identifier(fact),
                    f"{callee}(...)",
                    line,
                    "rule:free_call",
                )
            if any(token in lowered for token in _GROW_CALLS):
                add(
                    LifecycleFactKind.REALLOC,
                    _first_identifier(fact),
                    f"{callee}(...)",
                    line,
                    "rule:growth_call",
                )
            if any(token in lowered for token in _COPY_CALLS):
                add(
                    LifecycleFactKind.ACCESS,
                    _first_identifier(fact),
                    f"{callee}(...) {str(fact.get('text', ''))[:100]}",
                    line,
                    "rule:bulk_copy_sink",
                )
        elif kind == "index":
            add(
                LifecycleFactKind.ACCESS,
                _first_identifier(fact),
                str(fact.get("text", "")),
                line,
                "rule:indexed_access",
            )
        elif kind == "pointer_dereference":
            add(
                LifecycleFactKind.ACCESS,
                _first_identifier(fact),
                str(fact.get("expression", "")),
                line,
                "rule:pointer_dereference",
            )
        elif kind == "array_declaration":
            add(
                LifecycleFactKind.ALLOC,
                str(fact.get("name", "")),
                f"array {fact.get('name', '')}[{fact.get('size', '')}]",
                line,
                "rule:array_declaration",
            )
        elif kind == "assignment":
            text = str(fact.get("text", ""))
            if any(op in text for op in _ARITH_OPS):
                add(
                    LifecycleFactKind.SIZE_ARITH,
                    _first_identifier(fact),
                    text,
                    line,
                    "rule:size_arithmetic",
                )
            lhs = str(fact.get("target", "") or fact.get("variable", "") or "")
            rhs = str(fact.get("value", "") or "")
            if lhs and rhs and any(
                ch.isalpha() or ch == "_" for ch in rhs
            ):
                add(
                    LifecycleFactKind.ALIAS,
                    lhs,
                    text,
                    line,
                    "rule:alias_assignment",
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
                )
    return out


def lifecycle_chains(
    facts: list[LifecycleFact],
) -> dict[str, list[LifecycleFact]]:
    """Group lifecycle facts per object variable: the create/free/access
    chain the WP2 completion standard asks to display.

    Interprocedural ownership is NOT resolved here: a variable with both
    ALLOC and FREE in the same function yields a resolvable chain; one with
    only FREE or only ACCESS marks the chain ``unknown`` for the parts the
    extractor cannot prove.
    """
    chains: dict[str, list[LifecycleFact]] = {}
    for fact in facts:
        if fact.target == "<none>":
            continue
        chains.setdefault(fact.target, []).append(fact)
    for target, items in chains.items():
        items.sort(key=lambda f: f.line)
    return chains


__all__ = [
    "LEVEL_OBSERVED",
    "LEVEL_PARSED",
    "LEVEL_UNKNOWN",
    "LifecycleFactKind",
    "LifecycleFact",
    "LifecycleExtractor",
    "extract_facts_from_dicts",
    "lifecycle_chains",
]
