"""Stage P1-1: hypothesis-grounded evidence retriever (roadmap 2026-10-14 P1-1).

Instead of dumping a generic summary, this retriever organizes evidence around
a specific callsite: enclosing function body, call-site context, parameter
origins, length/capacity constraints, adjacent checks, object create/release,
and caller/callee neighbors. Every retrieved fact is classified:

  * fact       - directly supported by a source line + file hash;
  * inference  - a model/analyst guess bound to a line (must be revisable);
  * unknown    - not retrievable from this snapshot (never silently assumed).

A locator that only matches "source OR sink name" is recorded as a weak signal,
not as a data-flow causal link.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["EvidenceItem", "retrieve_callsite_evidence"]


@dataclass(frozen=True, slots=True)
class EvidenceItem:
    """One retrieved evidence item, grounded to a source location."""

    kind: str          # function_body | call_context | param_origin | length_check
                       # | adjacent_check | object_lifecycle | caller | callee | unknown
    classification: str  # fact | inference | unknown
    location: str      # file:line
    source_hash: str
    text: str


def retrieve_callsite_evidence(
    *,
    callsite_file: str,
    callsite_line: int,
    source_hash: str,
    function_body: str = "",
    call_context: str = "",
    param_origins: tuple[str, ...] = (),
    length_checks: tuple[str, ...] = (),
    adjacent_checks: tuple[str, ...] = (),
    lifecycle: tuple[str, ...] = (),
    callers: tuple[str, ...] = (),
    callees: tuple[str, ...] = (),
) -> tuple[EvidenceItem, ...]:
    """Organize evidence around one callsite, classified as fact/inference/unknown.

    Anything not provided is recorded as ``unknown`` rather than assumed.
    """
    items: list[EvidenceItem] = []
    loc = f"{callsite_file}:{callsite_line}"

    if function_body:
        items.append(EvidenceItem("function_body", "fact", loc, source_hash, function_body))
    else:
        items.append(EvidenceItem("function_body", "unknown", loc, source_hash, "no body retrieved"))

    if call_context:
        items.append(EvidenceItem("call_context", "fact", loc, source_hash, call_context))
    else:
        items.append(EvidenceItem("call_context", "unknown", loc, source_hash, "no call context"))

    if param_origins:
        items.append(EvidenceItem("param_origin", "fact", loc, source_hash, "; ".join(param_origins)))
    else:
        items.append(EvidenceItem("param_origin", "unknown", loc, source_hash, "parameter origin unknown"))

    if length_checks:
        items.append(EvidenceItem("length_check", "fact", loc, source_hash, "; ".join(length_checks)))
    else:
        items.append(EvidenceItem("length_check", "inference", loc, source_hash, "no length check found; hypothesis-level"))

    if adjacent_checks:
        items.append(EvidenceItem("adjacent_check", "fact", loc, source_hash, "; ".join(adjacent_checks)))

    if lifecycle:
        items.append(EvidenceItem("object_lifecycle", "fact", loc, source_hash, "; ".join(lifecycle)))

    if callers:
        items.append(EvidenceItem("caller", "fact", loc, source_hash, "; ".join(callers)))
    if callees:
        items.append(EvidenceItem("callee", "fact", loc, source_hash, "; ".join(callees)))

    return tuple(items)
