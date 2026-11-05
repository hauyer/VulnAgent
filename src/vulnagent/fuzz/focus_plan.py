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

from collections.abc import Callable
from dataclasses import dataclass, field

from vulnagent.fuzz.direction_hint import HINT_READY, DirectionHint
from vulnagent.research.taint import TaintSummary

#: Tiers that participate in focus, highest harm first (spec F02.1 rule 2).
#: ``read`` is the lowest-harm tier and is usually a ``memcpy`` source, so it
#: is deliberately excluded together with ``unknown``.
FOCUS_TIERS: tuple[str, ...] = ("write", "exec", "leak")
_TIER_RANK: dict[str, int] = {tier: rank for rank, tier in enumerate(FOCUS_TIERS)}

DEFAULT_MAX_FOCUS = 8

FOCUS_READY = "focus_ready"
FOCUS_UNAVAILABLE = "focus_unavailable"

#: The only reasons that may mark a focus round as degraded (spec F02.4).
#: ``reason`` keeps the F02.1 form ``taint_summary:<status>``; these values say
#: *why* the taint fact was missing, so a report can never call this round a
#: successful "directed fuzz".
DEGRADED_NATIVE_AST_FACTS = "native_ast_facts_unavailable"
DEGRADED_TAINT_BUDGET = "taint_budget_exhausted"
DEGRADED_TAINT_PARSER = "taint_parser_unsupported"
DEGRADED_REASONS: tuple[str, ...] = (
    DEGRADED_NATIVE_AST_FACTS,
    DEGRADED_TAINT_BUDGET,
    DEGRADED_TAINT_PARSER,
)

_DEGRADED_BY_STATUS: dict[str, str] = {
    "missing": DEGRADED_NATIVE_AST_FACTS,
    "loader_failed": DEGRADED_NATIVE_AST_FACTS,
    "budget_exhausted": DEGRADED_TAINT_BUDGET,
    "unavailable": DEGRADED_TAINT_PARSER,
    "parser_unsupported": DEGRADED_TAINT_PARSER,
}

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


def _focus_symbol(function: str) -> str:
    """Reduce a recorded sink function to the bare symbol libFuzzer matches.

    AUD-15 records ``SinkRef.function`` from the declaration site, so a
    function declared in a nested scope arrives qualified
    (``libarchive.archive_string.archive_string_append``). ``-focus_function``
    accepts a symbol name, not a qualified path, so only the final segment can
    be emitted. ``path_id`` remains the identity of the underlying fact; this
    projection only changes how a name is spelled in the argv.
    """
    return function.rsplit(".", 1)[-1]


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
    degraded_reason: str = ""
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
    *, rejected: tuple[str, ...] = (), degraded_reason: str = "",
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
        degraded_reason=degraded_reason,
        applied=0,
        rejected_function_name=rejected,
        evidence=evidence,
    )


def focus_plan_from_loader(
    loader: Callable[[], TaintSummary | None],
    *, max_focus: int = DEFAULT_MAX_FOCUS,
    hint_provider: Callable[[TaintSummary | None], DirectionHint | None] | None = None,
) -> FocusPlan:
    """Map the taint summary produced by ``loader``, never letting it crash.

    ``loader`` is the injection point for ``ensure_taint(index).taint``. A
    missing ``index.taint``, a broken cache or a tracer failure is an
    *unavailable fact*, not a reason to abort the campaign: the round degrades
    to a plain fuzz and says so through ``degraded_reason``.

    ``hint_provider`` is optional and defaults to ``None``. When it is ``None``
    the produced plan is byte-identical to the pre-AUD-17 path; a provider
    failure is ignored (base order), never allowed to abort the campaign.
    """
    try:
        summary = loader()
    except Exception as exc:  # noqa: BLE001 - degrade explicitly, never crash
        return _unavailable(
            None, f"loader_failed:{type(exc).__name__}",
            degraded_reason=DEGRADED_NATIVE_AST_FACTS)
    hint: DirectionHint | None = None
    if hint_provider is not None:
        try:
            hint = hint_provider(summary)
        except Exception:  # noqa: BLE001 - a hint must never break the campaign
            hint = None
    return focus_functions_from_taint(
        summary, max_focus=max_focus, hint=hint)


def _hint_rank(
    hint: object, focusable: tuple[str, ...],
) -> dict[str, int] | None:
    """只接受「候选集严格排列」的 ready hint；其余一律按无 hint 处理。"""

    hint_status = getattr(hint, "status", None)
    hint_functions = getattr(hint, "functions", None)
    if hint_status != HINT_READY or not isinstance(hint_functions, (tuple, list)):
        return None
    if len(hint_functions) != len(focusable):
        return None
    if sorted(str(name) for name in hint_functions) != sorted(focusable):
        return None
    return {str(name): index for index, name in enumerate(hint_functions)}


def focus_functions_from_taint(
    summary: TaintSummary | None, *, max_focus: int = DEFAULT_MAX_FOCUS,
    hint: DirectionHint | None = None,
) -> FocusPlan:
    """Map a stored taint summary onto at most ``max_focus`` sink functions.

    Deterministic: same input twice yields field-identical output. Ordering is
    ``(tier_rank, sink.function, path_id)``; duplicate functions keep their
    first (highest) occurrence. Every emitted name is reduced to its final
    bare symbol (see ``_focus_symbol``), so two qualified names that share a
    symbol count as one function. A ready hint may only re-order functions
    *within the same tier*; it can never add, drop or promote a tier.
    """
    if isinstance(max_focus, bool) or not isinstance(max_focus, int):
        raise ValueError("max_focus must be an integer")
    if max_focus <= 0:
        raise ValueError("max_focus must be positive")

    if summary is None:
        return _unavailable(
            None, "missing", degraded_reason=DEGRADED_NATIVE_AST_FACTS)
    if summary.status == "budget_exhausted":
        # The tracer ran out of budget: "no sink" is NOT a measured fact, so
        # this must never be reported as a plain no-target answer.
        return _unavailable(
            summary, "budget_exhausted", degraded_reason=DEGRADED_TAINT_BUDGET)
    if summary.status != "path_found":
        return _unavailable(
            summary, summary.status,
            degraded_reason=_DEGRADED_BY_STATUS.get(summary.status, ""))

    candidates: list[tuple[int, str, str, str]] = []
    for path in summary.paths:
        tier = path.sink.tier
        rank = _TIER_RANK.get(tier)
        if rank is None:
            continue
        candidates.append((rank, path.sink.function, path.path_id, tier))

    focusable = tuple(dict.fromkeys(
        function for _rank, function, _path_id, _tier in sorted(candidates)))
    hint_rank = _hint_rank(hint, focusable)
    if hint_rank is None:
        candidates.sort()
    else:
        # tier 仍是第一键；hint 只重排同 tier 内的函数。
        candidates.sort(key=lambda item: (
            item[0], hint_rank.get(item[1], len(hint_rank)), item[1], item[2]))

    functions: list[str] = []
    rejected: list[str] = []
    seen: set[str] = set()
    for _rank, function, _path_id, _tier in candidates:
        symbol = _focus_symbol(function)
        if symbol in seen:
            continue
        seen.add(symbol)
        if not symbol.isidentifier() or symbol in _C_KEYWORDS:
            rejected.append(symbol)
            continue
        if len(functions) >= max_focus:
            continue
        functions.append(symbol)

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
