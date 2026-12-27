"""0day upgrade: patch-diff (N-day) and deep-path exploration (deterministic).

When a fix is available, the changed code is the highest-value lead for a
related (N-day) bug in versions that still carry the pattern. This module:

  * :func:`diff_sources` — align a vulnerable and a fixed source, identify
    added/removed lines and the functions that changed.
  * :func:`patch_leads` — turn the changed functions into concrete leads
    (where a guard was added, a length check inserted, etc.).
  * :func:`deep_path_inputs` — produce input-spec edges that drive the target
    toward deep branches (the lightweight, specification-based stand-in for
    full concolic execution; it is labeled as such, not claimed equivalent).

No external model or solver is used.
"""

from __future__ import annotations

from dataclasses import dataclass, field

__all__ = [
    "SourceDiff",
    "PatchLead",
    "diff_sources",
    "patch_leads",
    "deep_path_inputs",
]


@dataclass(frozen=True, slots=True)
class Hunk:
    old_start: int
    new_start: int
    removed: tuple[str, ...]
    added: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class SourceDiff:
    changed_functions: tuple[str, ...]
    hunks: tuple[Hunk, ...]
    added: int
    removed: int


def _function_of(line: str) -> str | None:
    """Best-effort enclosing function name from a signature-like line."""
    s = line.strip()
    if not s or s.startswith(("//", "#", "/*")):
        return None
    if "(" in s and s.endswith("{"):
        head = s.split("(")[0].split()
        return head[-1] if head else None
    return None


def diff_sources(
    vulnerable: str,
    fixed: str,
) -> SourceDiff:
    """Line-diff two sources and record the functions that changed.

    A simple deterministic LCS-free diff is sufficient for lead generation:
    lines present only in the fixed source are 'added', lines only in the
    vulnerable source are 'removed'.
    """
    vul = vulnerable.splitlines()
    fix = fixed.splitlines()
    vul_set, fix_set = set(vul), set(fix)
    removed = [l for l in vul if l not in fix_set]
    added = [l for l in fix if l not in vul_set]
    changed: set[str] = set()
    for l in added + removed:
        fn = _function_of(l)
        if fn:
            changed.add(fn)
    # A guard added inside a body does not include the signature; attribute
    # the change to the nearest preceding function in the fixed source.
    if not changed:
        current = None
        for l in fix:
            fn = _function_of(l)
            if fn:
                current = fn
            if l in added and current:
                changed.add(current)
    hunk = Hunk(
        old_start=0, new_start=0,
        removed=tuple(removed), added=tuple(added),
    )
    return SourceDiff(
        changed_functions=tuple(sorted(changed)),
        hunks=(hunk,), added=len(added), removed=len(removed),
    )


@dataclass(frozen=True, slots=True)
class PatchLead:
    """A concrete lead derived from a patch."""

    function: str
    kind: str  # guard_added / length_check / bounds_check / changed
    detail: str


def patch_leads(diff: SourceDiff) -> tuple[PatchLead, ...]:
    """Convert a source diff into actionable leads.

    Classify added lines: a length/size comparison -> length_check; a
    range/guard (if/<, return) -> guard_added; otherwise changed.
    """
    leads: list[PatchLead] = []
    for fn in diff.changed_functions:
        kind = "changed"
        detail = ""
        for h in diff.hunks:
            for l in h.added:
                low = l.strip().lower()
                if any(k in low for k in ("len", "size", "count")) and (
                    "<" in low or ">" in low or "==" in low
                ):
                    kind, detail = "length_check", l.strip()
                elif low.startswith("if") or "return" in low:
                    if kind != "length_check":
                        kind, detail = "guard_added", l.strip()
        leads.append(PatchLead(function=fn, kind=kind, detail=detail))
    return tuple(leads)


def deep_path_inputs(
    *,
    capacity: int,
    depth_levels: int = 3,
) -> tuple[tuple[str, int], ...]:
    """Produce input-spec edges that drive deep branches.

    For each depth level, return a (label, length) pair that nests to that
    depth and walks the capacity edge. This is the lightweight,
    specification-based stand-in for full concolic execution.
    """
    edges = (capacity - 1, capacity, capacity + 1)
    out: list[tuple[str, int]] = []
    for d in range(1, depth_levels + 1):
        for edge in edges:
            out.append((f"depth{d}-{edge}", edge))
    return tuple(out)
