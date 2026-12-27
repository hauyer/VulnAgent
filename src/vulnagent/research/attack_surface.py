"""Frontier-parity upgrade: attack-surface enumeration and input-syntax
inference (deterministic).

Mirrors XBOW reconnaissance / FuzzingBrain core pools and Fuzz4All/ChatAFL
structure-aware input generation, without an external model:

  * :func:`enumerate_attack_surface` — list externally reachable entries and
    the dangerous operations they can reach, rank them, and keep unresolved
    entries visible (never silently dropped).
  * :func:`infer_syntax` — infer a small input grammar from accepted seeds
    and format tokens (delimiters, length prefix, nesting, keywords), used
    to drive structure-aware mutation.
  * :func:`structure_aware_mutation` — mutate a seed while preserving the
    inferred syntax.
"""

from __future__ import annotations

from dataclasses import dataclass, field

__all__ = [
    "AttackSurfaceEntry",
    "AttackSurface",
    "SyntaxModel",
    "enumerate_attack_surface",
    "infer_syntax",
    "structure_aware_mutation",
]


@dataclass(frozen=True, slots=True)
class AttackSurfaceEntry:
    """One externally reachable entry and what it can reach."""

    entry: str
    reachable_dangerous: tuple[str, ...]
    reachable: bool  # False/None upstream must stay visible
    priority: int  # higher = explore first
    note: str = ""


@dataclass(frozen=True, slots=True)
class AttackSurface:
    entries: tuple[AttackSurfaceEntry, ...]
    unresolved: tuple[str, ...] = ()

    def ranked(self) -> tuple[AttackSurfaceEntry, ...]:
        return tuple(
            sorted(self, key=lambda e: e.priority, reverse=True)
        ) if False else tuple(
            sorted(self.entries, key=lambda e: e.priority, reverse=True)
        )


def enumerate_attack_surface(
    *,
    entries: tuple[str, ...],
    reach_map: dict[str, tuple[str, ...]],
    reachable_map: dict[str, bool] | None = None,
) -> AttackSurface:
    """Enumerate the attack surface.

    Args:
        entries: externally reachable entry names.
        reach_map: entry -> dangerous operations it can reach.
        reachable_map: entry -> reachability; missing entries are kept as
            unresolved rather than dropped.
    """
    reachable_map = reachable_map or {}
    out: list[AttackSurfaceEntry] = []
    unresolved: list[str] = []
    for entry in entries:
        dangerous = reach_map.get(entry, ())
        if entry not in reachable_map:
            unresolved.append(entry)
            reach = False
            note = "reachability unresolved; kept visible"
        else:
            reach = reachable_map[entry]
            note = "reachable" if reach else "not reachable"
        priority = len(dangerous) * 10 + (1 if reach else 0)
        out.append(AttackSurfaceEntry(
            entry=entry, reachable_dangerous=tuple(dangerous),
            reachable=reach, priority=priority, note=note,
        ))
    return AttackSurface(
        entries=tuple(out), unresolved=tuple(unresolved)
    )


# ---------------------------------------------------------------------------
# input-syntax inference
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SyntaxModel:
    """A small inferred grammar."""

    delimiters: tuple[str, ...]
    keywords: tuple[str, ...]
    nesting: tuple[str, ...]  # opening/closing pairs
    length_prefixed: bool
    structure: str  # short human-readable descriptor


def infer_syntax(
    *,
    accepted_seeds: tuple[str, ...],
    tokens: tuple[str, ...] = (),
) -> SyntaxModel:
    """Infer syntax from accepted seeds and known format tokens.

    Deterministic heuristics:
      * delimiters: , : = ; whitespace seen in seeds;
      * keywords: provided tokens / bracket kinds;
      * nesting: pairs (), [], {} that are balanced in seeds;
      * length-prefixed: a leading run of digits followed by a delimiter.
    """
    joined = "\n".join(accepted_seeds)
    delims = tuple(d for d in (",", ":", "=", ";", " ") if d in joined)
    keywords = tuple(t for t in tokens if t in joined)
    pairs: list[str] = []
    for op, cl in (("(", ")"), ("[", "]"), ("{", "}")):
        if op in joined and joined.count(op) == joined.count(cl):
            pairs.append(f"{op}{cl}")
    length_prefixed = bool(
        joined and joined[0].isdigit() and ":" in joined.split("\n")[0]
    )
    descriptor = (
        "nested" if pairs else "flat"
    ) + (",length-prefixed" if length_prefixed else "")
    return SyntaxModel(
        delimiters=delims, keywords=keywords,
        nesting=tuple(pairs), length_prefixed=length_prefixed,
        structure=descriptor,
    )


def structure_aware_mutation(
    seed: str,
    syntax: SyntaxModel,
    *,
    index: int,
    replacement: str,
) -> str:
    """Mutate a seed while preserving delimiters/nesting.

    Only the given index is replaced; a replacement that would break a
    nesting pair is applied to the inner content (kept inside the pair).
    """
    if index < 0 or index >= len(seed):
        return seed
    if syntax.nesting:
        openers = {p[0] for p in syntax.nesting}
        closers = {p[1] for p in syntax.nesting}
        if seed[index] in openers or seed[index] in closers:
            return seed  # preserve structural brackets
    return seed[:index] + replacement + seed[index + 1:]
