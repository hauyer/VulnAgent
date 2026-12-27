"""Stage 3: bounded, honest propagation facts (roadmap §6.1).

Builds a LIMITED intraprocedural propagation view from the existing AST call
facts and lifecycle facts:

  * ``assignment_flow`` - ``x = y`` / ``x = f(y, ...)``: where a variable's
    value comes from (assigned_to <- argument identifiers).
  * ``call_argument``   - callee parameter <- actual argument expression at
    a call site (how input reaches a dangerous call through parameters).
  * ``length_relation`` - condition/index expressions involving length/size/
    count/capacity variables near a call.
  * ``lifecycle_adjacent`` - a lifecycle-tracked object variable appearing in
    the same function as a call/assignment (alloc/free/access vicinity).

Honesty boundary (dev doc §6.1): every fact is a *lead*, never a taint path.
A function name appearing on a source line does not prove a defect; a call
graph path is only a clue. Unresolvable links are recorded as ``unknown``,
never assumed.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:  # pragma: no cover - type-checking only (breaks cycle)
    from vulnagent.research.program_model import ProgramMap

__all__ = ["PropagationFact", "PropagationDigest", "extract_bounded_propagation"]

#: Length-like variable tokens (Chinese + English + common C names).
_LENGTH_TOKENS = (
    "len", "length", "size", "count", "capacity", "offset", "index",
    "nbytes", "buflen", "remaining", "left", "total", "pos", "end",
    "长度", "大小", "容量", "索引", "剩余",
)

_PROPAGATION_KINDS = (
    "assignment_flow",
    "call_argument",
    "length_relation",
    "lifecycle_adjacent",
)


@dataclass(frozen=True, slots=True)
class PropagationFact:
    """One bounded propagation lead, grounded to a source location.

    Attributes:
        kind: assignment_flow | call_argument | length_relation |
            lifecycle_adjacent.
        source: the origin side (expression / variable / callee param).
        target: the destination side (variable / callee name).
        file: source file.
        line: 1-based line, 0 if unknown.
        classification: fact (source line supports it) | inference |
            unknown (not resolvable from this snapshot).
        note: honest caveat (never a verdict).
    """

    kind: str
    source: str
    target: str
    file: str
    line: int
    classification: str
    note: str = ""


@dataclass(frozen=True, slots=True)
class PropagationDigest:
    facts: tuple[PropagationFact, ...] = ()
    #: WP2 truncation: when the fact budget is hit, the dropped facts are
    #: reported rather than silently lost.
    truncated: bool = False
    total_facts: int = 0
    kept_facts: int = 0
    limit: int = 0

    def summary_text(self, max_items: int = 10) -> str:
        """Bounded digest for prompts; empty = no propagation facts extracted."""
        if not self.facts:
            return "propagation: no bounded propagation facts extracted"
        heads: list[str] = []
        for f in self.facts[:max_items]:
            heads.append(
                f"{f.kind}:{f.source}->{f.target}@{f.file}:{f.line}"
                f"({f.classification})"
            )
        text = "propagation(leads only, not taint paths): " + "; ".join(heads)
        if self.truncated:
            text += (
                f" [TRUNCATED: kept {self.kept_facts}/{self.total_facts} "
                f"at limit {self.limit}]"
            )
        return text[: 1200]


def _flatten(items: Any) -> list[str]:
    """Flatten nested identifier lists (argument_identifiers may be [[]])."""
    out: list[str] = []
    stack = list(items or [])
    while stack:
        item = stack.pop()
        if isinstance(item, list):
            stack.extend(item)
        elif isinstance(item, str) and item.strip():
            if item not in out:
                out.append(item)
    return out


def _identifiers(fact: dict) -> list[str]:
    """Identifiers from a fact's argument/identifier lists (bounded)."""
    out: list[str] = []
    for key in ("identifiers", "argument_identifiers"):
        for item in _flatten(fact.get(key)):
            if item not in out:
                out.append(item)
    return out


def _is_length_token(name: str) -> bool:
    base = name.strip().casefold().lstrip("*&")
    return any(tok in base for tok in _LENGTH_TOKENS)


def _assigned_targets(fact: dict) -> list[str]:
    """Names assigned by this statement (assigned_to may be list, str or None)."""
    raw = fact.get("assigned_to", [])
    if raw is None:
        return []
    if isinstance(raw, str):
        raw = [raw]
    return [str(x) for x in raw if isinstance(x, str) and x.strip()]


def extract_bounded_propagation(pm: "ProgramMap") -> PropagationDigest:
    """Extract bounded propagation leads from AST call facts + lifecycle facts.

    Intraprocedural only: parameter origins, assignment flows, length
    relations. Call-graph paths are NOT treated as data flow.
    """
    facts: list[PropagationFact] = []
    lifecycle_targets = {f.target for f in pm.lifecycle_facts if f.target}

    for fact in pm.call_facts:
        file = str(fact.get("file", "unknown"))
        line = int(fact.get("line") or 0)
        kind = str(fact.get("kind", ""))

        if kind == "assignment":
            assigned = _assigned_targets(fact)
            for target in assigned:
                for ident in _identifiers(fact):
                    facts.append(
                        PropagationFact(
                            kind="assignment_flow",
                            source=ident,
                            target=target,
                            file=file,
                            line=line,
                            classification="fact",
                            note="value origin for this assignment (intraprocedural)",
                        )
                    )
        elif kind == "call":
            callee = str(fact.get("callee", "")).strip().split("(")[0].strip()
            # Object creation / reassignment flow: x = callee(...).
            for target in _assigned_targets(fact):
                if callee:
                    facts.append(
                        PropagationFact(
                            kind="assignment_flow",
                            source=callee,
                            target=target,
                            file=file,
                            line=line,
                            classification="fact",
                            note="variable bound to call result (intraprocedural)",
                        )
                    )
            args = _identifiers(fact)
            for arg in args:
                # Callee parameter <- actual argument: how input reaches a
                # dangerous operation through parameters.
                facts.append(
                    PropagationFact(
                        kind="call_argument",
                        source=arg,
                        target=callee,
                        file=file,
                        line=line,
                        classification="fact",
                        note="argument reaches callee; data-flow beyond the "
                             "boundary is NOT claimed",
                    )
                )
        elif kind == "condition":
            for ident in _identifiers(fact):
                if _is_length_token(ident):
                    facts.append(
                        PropagationFact(
                            kind="length_relation",
                            source=ident,
                            target=str(fact.get("expression", ""))[:120],
                            file=file,
                            line=line,
                            classification="fact",
                            note="syntactic length/index guard; path-sensitivity "
                                 "not analyzed",
                        )
                    )

        # Lifecycle adjacency: a lifecycle-tracked object variable participates
        # in this statement (alloc/free/access vicinity).
        involved = set(_identifiers(fact)) | set(_assigned_targets(fact))
        for target in sorted(involved & lifecycle_targets):
            facts.append(
                PropagationFact(
                    kind="lifecycle_adjacent",
                    source=target,
                    target=str(fact.get("expression", ""))[:80]
                    or str(fact.get("callee", ""))[:80],
                    file=file,
                    line=line,
                    classification="fact",
                    note="lifecycle-tracked object appears here; free/use "
                         "ordering not proven",
                )
            )

    # Deduplicate exact duplicates while keeping order. lifecycle_adjacent is
    # deduplicated per target (its location jitter across statements is noise);
    # other facts keep per-location identity.
    seen: set[tuple[Any, ...]] = set()
    unique: list[PropagationFact] = []
    for f in facts:
        if f.kind == "lifecycle_adjacent":
            key = (f.kind, f.source, f.target)
        else:
            key = (f.kind, f.source, f.target, f.file, f.line)
        if key in seen:
            continue
        seen.add(key)
        unique.append(f)
    limit = 200
    total = len(unique)
    kept = unique[:limit]
    return PropagationDigest(
        facts=tuple(kept),
        truncated=total > limit,
        total_facts=total,
        kept_facts=len(kept),
        limit=limit,
    )
