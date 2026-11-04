"""Deterministic ``TaintSummary`` -> libFuzzer focus list (declaration only).

This module is the only source of "which functions are worth focusing". It
reads the AUD-15 taint summary (``ensure_taint(index).taint``): its
``TaintSummary.status`` field and its ``paths``. It never re-computes taint,
never reads the hypothesis annotation ``taint_status``
(``research.hypothesis``) and never invents a second curated-list of
interesting functions. A focus list only re-orders the campaign budget; it
cannot change reachability and it never writes a finding, a severity or a
vulnerability status.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from vulnagent.research.taint import TaintSummary

#: Tiers that participate in focus, highest harm first (spec F02.1 rule 2).
#: ``read`` is the lowest-harm tier and is usually a ``memcpy`` source, so it
#: is deliberately excluded together with ``unknown``.
FOCUS_TIERS: tuple[str, ...] = ("write", "exec", "leak")
_TIER_RANK: dict[str, int] = {tier: rank for rank, tier in enumerate(FOCUS_TIERS)}

DEFAULT_MAX_FOCUS = 8

FOCUS_READY = "focus_ready"
FOCUS_UNAVAILABLE = "focus_unavailable"

#: C keywords that are never valid function names (``str.isidentifier`` alone
#: would accept them).
_C_KEYWORDS: frozenset[str] = frozenset({
    "auto", "break", "case", "char", "const", "continue", "default", "do",
    "double", "else", "enum", "extern", "float", "for", "goto", "if",
    "inline", "int", "long", "register", "restrict", "return", "short",
    "signed", "sizeof", "static", "struct", "switch", "typedef", "union",
    "unsigned", "void", "volatile", "while", "_Alignas", "_Alignof",
    "_Atomic", "_Bool", "_Complex", "_Generic", "_Imaginary", "_Noreturn",
    "_Static_assert", "_Thread_local",
})


@dataclass(frozen=True, slots=True)
class FocusPlan:
    """Result of the taint -> focus mapping.

    ``functions`` is empty unless ``status`` is ``focus_ready``; ``applied``
    counts the functions actually emitted, so a rejected name never inflates
    the applied budget.
    """

    status: str
    reason: str
    functions: tuple[str, ...] = ()
    applied: int = 0
    rejected_function_name: tuple[str, ...] = ()
    evidence: dict[str, str] = field(default_factory=dict)

    def focus_flags(self) -> tuple[str, ...]:
        """Return the exact ``-focus_function=...`` argv fragment (one per name).

        Only a ready plan with a positive applied count may emit flags; an
        inconsistent plan cannot smuggle a focus flag into the argv.
        """
        if self.status != FOCUS_READY or self.applied <= 0:
            return ()
        return tuple(f"-focus_function={name}" for name in self.functions)


def _unavailable(
    summary: TaintSummary | None, status: str,
    *, rejected: tuple[str, ...] = (),
) -> FocusPlan:
    evidence: dict[str, str] = {}
    if summary is not None:
        evidence = {
            "taint_digest": summary.taint_digest,
            "index_digest": summary.index_digest,
        }
    return FocusPlan(
        status=FOCUS_UNAVAILABLE,
        reason=f"taint_summary:{status}",
        functions=(),
        applied=0,
        rejected_function_name=rejected,
        evidence=evidence,
    )


def focus_functions_from_taint(
    summary: TaintSummary | None, *, max_focus: int = DEFAULT_MAX_FOCUS,
) -> FocusPlan:
    """Map a stored taint summary onto at most ``max_focus`` sink functions.

    Deterministic: same input twice yields field-identical output. Ordering is
    ``(tier_rank, sink.function, path_id)``; duplicate functions keep their
    first (highest) occurrence.
    """
    if isinstance(max_focus, bool) or not isinstance(max_focus, int):
        raise ValueError("max_focus must be an integer")
    if max_focus <= 0:
        raise ValueError("max_focus must be positive")

    if summary is None:
        return _unavailable(None, "missing")
    if summary.status == "budget_exhausted":
        # The tracer ran out of budget: "no sink" is NOT a measured fact, so
        # this must never be reported as a plain no-target answer.
        return _unavailable(summary, "budget_exhausted")
    if summary.status != "path_found":
        return _unavailable(summary, summary.status)

    candidates: list[tuple[int, str, str, str]] = []
    for path in summary.paths:
        tier = path.sink.tier
        rank = _TIER_RANK.get(tier)
        if rank is None:
            continue
        candidates.append((rank, path.sink.function, path.path_id, tier))
    candidates.sort()

    functions: list[str] = []
    rejected: list[str] = []
    seen: set[str] = set()
    for _rank, function, _path_id, _tier in candidates:
        if function in seen:
            continue
        seen.add(function)
        if not function.isidentifier() or function in _C_KEYWORDS:
            rejected.append(function)
            continue
        if len(functions) >= max_focus:
            continue
        functions.append(function)

    if not functions:
        # Every candidate was a non-focus tier or rejected; an empty focus list
        # is a refusal, not a ready plan with zero entries.
        return _unavailable(
            summary, "path_found_no_focusable_sink",
            rejected=tuple(sorted(set(rejected))))

    return FocusPlan(
        status=FOCUS_READY,
        reason=f"taint_summary:path_found tid={len(functions)}",
        functions=tuple(functions),
        applied=len(functions),
        rejected_function_name=tuple(sorted(set(rejected))),
        evidence={
            "taint_digest": summary.taint_digest,
            "index_digest": summary.index_digest,
        },
    )
