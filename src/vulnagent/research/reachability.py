"""Stage II-2: inter-procedural reachability chains (roadmap §3 II-2).

The ProgramMap gives us the *call graph*. This module is the first "sight":
it finds, for every dangerous sink, the call chains that lead from an entry
point to that sink, and classifies whether a sink is

  * ``reachable``               — some entry can reach it through the call graph;
  * ``reachable_uncalled``      — reachable AND not observed in the coverage
                                  snapshot (the fuzz campaign never reached it);
  * ``statically_unreachable``   — no entry reaches it (dead / only dynamic).

Honesty boundary: this is **call-graph reachability**, not data-flow. We do
no alias, pointer, or path-sensitive analysis. A chain here is an *evidence
lead* for the Lead agent, never a verdict that the sink is actually
triggerable.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass

from vulnagent.research.program_model import ProgramMap

__all__ = [
    "ReachChain",
    "ReachabilitySummary",
    "SCOPE_FUNCTION_LEVEL_STATIC_ONLY",
    "reachable_chains",
    "reachable_function_names",
    "classify_reachable",
    "summarize_reachability",
]

#: Fixed vocabulary for the capability boundary of a reachability summary.
#: Static call-graph reachability is function-level only; a summary may never
#: claim callsite-level or dynamic reachability under a free-text scope.
SCOPE_FUNCTION_LEVEL_STATIC_ONLY = "function_level_static_only"


@dataclass(frozen=True, slots=True)
class ReachChain:
    """One call chain from an entry point to a dangerous sink."""

    entry: str
    path: tuple[str, ...]  # entry -> f1 -> ... -> sink
    sink: str


def _entry_names(pm: ProgramMap) -> list[str]:
    names: list[str] = []
    for ep in pm.entry_points:
        if isinstance(ep, dict):
            for key in ("name", "qualified_name", "symbol"):
                v = ep.get(key)
                if isinstance(v, str) and v:
                    names.append(v)
    return names


def reachable_function_names(pm: ProgramMap) -> set[str]:
    """BFS over the static call graph starting from declared entry points.

    This is the single reachability traversal in the codebase: the coverage
    profile delegates here instead of keeping a second BFS. Entry names are the
    declarations recorded in ``ProgramMap.entry_points`` (``name``,
    ``qualified_name`` or ``symbol``); reachability stays function-level and
    says nothing about data flow or actual triggerability.
    """
    seen: set[str] = set()
    queue: deque[str] = deque(_entry_names(pm))
    while queue:
        fn = queue.popleft()
        if fn in seen:
            continue
        seen.add(fn)
        for callee in pm.call_graph.get(fn, ()):
            if callee not in seen:
                queue.append(callee)
    return seen


def reachable_chains(
    pm: ProgramMap,
    sinks: set[str],
    *,
    max_paths_per_entry: int = 32,
    max_depth: int = 16,
) -> tuple[list[ReachChain], bool]:
    """Enumerate entry-to-sink call chains over the static call graph.

    P0-2: ``max_paths_per_entry`` now actually bounds the result; when the bound
    is hit, the second return value ``truncated`` is True so the caller can
    record it. Empty entry points return empty chains + truncated=False (the
    caller must treat that as ``unknown``, not ``unreachable``).

    Returns:
        (chains, truncated)
    """
    chains: list[ReachChain] = []
    seen_paths: set[tuple[str, ...]] = set()
    truncated = False

    for entry in _entry_names(pm):
        stack: list[str] = [entry]
        visited_here: set[str] = {entry}
        paths_for_entry = 0

        def dfs(node: str, depth: int) -> None:
            nonlocal paths_for_entry, truncated
            if depth > max_depth:
                return
            if paths_for_entry >= max_paths_per_entry:
                truncated = True
                return
            if node in sinks:
                path = tuple(stack)
                if path not in seen_paths:
                    seen_paths.add(path)
                    chains.append(ReachChain(entry=entry, path=path, sink=node))
                    paths_for_entry += 1
                return
            for callee in pm.call_graph.get(node, ()):
                if callee in visited_here:
                    continue
                visited_here.add(callee)
                stack.append(callee)
                dfs(callee, depth + 1)
                stack.pop()
                visited_here.discard(callee)

        dfs(entry, 0)
    return chains, truncated


def classify_reachable(
    pm: ProgramMap,
    sinks: set[str],
    *,
    covered: set[str] | None = None,
) -> dict[str, list[str] | str | bool]:
    """Classify every sink into reachable / reachable_uncalled / unknown.

    P0-2 correction: when there are no entry points, the result is ``unknown``
    (we cannot say reachable OR unreachable). When ``covered`` is None, the
    coverage state is unknown and ``reachable_uncalled`` is not emitted.
    ``truncated`` records whether the path bound was hit.
    """
    entry_names = _entry_names(pm)
    if not entry_names:
        return {
            "reachable": [],
            "reachable_uncalled": [],
            "unknown": sorted(sinks),
            "reason": "no entry points; cannot classify reachability",
            "truncated": False,
        }

    chains, truncated = reachable_chains(pm, sinks)
    reachable_set = {c.sink for c in chains}

    reachable = sorted(reachable_set)
    if covered is None:
        # Coverage unknown: do not claim "uncalled".
        uncalled: list[str] = []
    else:
        uncalled = sorted(s for s in reachable_set if s not in covered)

    return {
        "reachable": reachable,
        "reachable_uncalled": uncalled,
        "unknown": sorted(s for s in sinks if s not in reachable_set),
        "reason": "",
        "truncated": truncated,
    }


@dataclass(frozen=True, slots=True)
class ReachabilitySummary:
    """Frozen, research-internal projection of one reachability classification.

    ``status`` is ``classified`` only when the call graph had usable entry
    points; otherwise it is ``unknown`` and every sink is reported as unknown.
    ``unknown`` never means unreachable. ``scope`` is a fixed vocabulary value
    (see :data:`SCOPE_FUNCTION_LEVEL_STATIC_ONLY`); the summary makes no
    callsite-level or dynamic reachability claim.
    """

    status: str
    reachable_sinks: tuple[str, ...] = ()
    unknown_sinks: tuple[str, ...] = ()
    truncated: bool = False
    reason: str = ""
    entry_count: int = 0
    sink_count: int = 0
    unattributed_callsites: int = 0
    index_digest: str = ""
    scope: str = SCOPE_FUNCTION_LEVEL_STATIC_ONLY

    def __post_init__(self) -> None:
        if self.scope != SCOPE_FUNCTION_LEVEL_STATIC_ONLY:
            raise ValueError(
                "ReachabilitySummary.scope must be "
                f"{SCOPE_FUNCTION_LEVEL_STATIC_ONLY!r}"
            )


def summarize_reachability(
    pm: ProgramMap,
    sinks: set[str],
    *,
    covered: set[str] | None = None,
    unattributed_callsites: int = 0,
    index_digest: str = "",
) -> ReachabilitySummary:
    """Project :func:`classify_reachable` into one frozen summary.

    No traversal is added here: classification (and therefore path
    enumeration) is delegated to the single classifier. ``covered=None`` keeps
    the coverage state unknown and makes no ``reachable_uncalled`` claim.
    ``unattributed_callsites`` records how many indexed call sites had no
    entry->callsite path; it is a coverage gap, not evidence of unreachability.
    """
    entry_count = len(_entry_names(pm))
    classified = classify_reachable(pm, sinks, covered=covered)
    return ReachabilitySummary(
        status="unknown" if classified["reason"] else "classified",
        reachable_sinks=tuple(classified["reachable"]),
        unknown_sinks=tuple(classified["unknown"]),
        truncated=bool(classified["truncated"]),
        reason=str(classified["reason"]),
        entry_count=entry_count,
        sink_count=len(sinks),
        unattributed_callsites=max(0, int(unattributed_callsites)),
        index_digest=str(index_digest),
    )
