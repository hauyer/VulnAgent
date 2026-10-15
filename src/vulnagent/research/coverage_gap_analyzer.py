"""Reachable-vs-covered gap analysis + Fuzz Blocker table.

Frontier-research increment (see
``docs/05_development/24_frontier_research_2025_2026.md``): once the static
layer (Batch B :class:`~vulnagent.research.target_ref.TargetRef` registry) has
enumerated which dangerous call sites are *reachable* from a harness entry,
and the dynamic layer (Batch C
:class:`~vulnagent.research.run_observation.RunObservation`) has recorded what a
fuzz episode actually touched, the two must be diffed.

The diff answers a concrete fuzzing question: *which reachable call sites did
we never hit, and why?* Each such site becomes a :class:`FuzzBlocker` with a
reason that tells the mutator/seed loop where to push next:

* ``entry_not_reached`` -- the harness entry itself was never covered (the
  input format was rejected or the entry path is dead);
* ``callsite_not_reached`` -- the entry ran but the enclosing function of the
  dangerous call was not covered;
* ``condition_not_met`` -- the call site *was* covered but the vulnerable
  condition never fired this budget window (the fuzzer reached the code but
  not the bug).

Blockers are sorted by fuzz priority: shortest distance from the entry first
(cheapest path to open), then by the size of the uncovered enclosing function
(largest payoff).

This module is research-internal. It reads the frozen public contracts only
through the already-imported Batch B/C DTOs; it never writes
``VulnerabilityCandidate.status`` and never touches ``CONFIRMED``.
"""

from __future__ import annotations

from dataclasses import dataclass
from collections.abc import Iterable, Sequence

from vulnagent.research.run_observation import (
    REASON_CONDITION_NOT_MET,
    RunObservation,
)
from vulnagent.research.target_ref import TargetRef

__all__ = [
    "FuzzBlocker",
    "CoverageGapReport",
    "analyze_coverage_gap",
    "BLOCKER_ENTRY_NOT_REACHED",
    "BLOCKER_CALLSITE_NOT_REACHED",
    "BLOCKER_CONDITION_NOT_MET",
    #: Sentinel distance for a callsite whose entry->callsite path was never
    #: resolved (indirect call / function pointer). Such sites sink to the
    #: bottom of the priority order rather than being treated as distance 0.
    "UNKNOWN_DISTANCE",
]

BLOCKER_ENTRY_NOT_REACHED = "entry_not_reached"
BLOCKER_CALLSITE_NOT_REACHED = "callsite_not_reached"
BLOCKER_CONDITION_NOT_MET = "condition_not_met"

UNKNOWN_DISTANCE = -1

#: A callsite id produced by :func:`~vulnagent.research.target_ref.stable_callsite_id`
#: always starts with ``cs-``. Observations carry arbitrary evidence refs; we
#: only treat ones that look like callsite ids as reachability signals.
_CALLSITE_ID_PREFIX = "cs-"


@dataclass(frozen=True, slots=True)
class FuzzBlocker:
    """One reachable-but-uncovered (or reached-but-unsatisfying) call site.

    Attributes:
        callsite_id: stable Batch B callsite id (``cs-...``).
        enclosing_function: business function that makes the dangerous call.
        blocker_reason: why fuzzing has not yet opened this site; one of the
            ``BLOCKER_*`` constants.
        distance_from_entry: number of edges on the resolved entry->callsite
            path; :data:`UNKNOWN_DISTANCE` (``-1``) when the path is
            unresolved.
    """

    callsite_id: str
    enclosing_function: str
    blocker_reason: str
    distance_from_entry: int


@dataclass(frozen=True, slots=True)
class CoverageGapReport:
    """Result of diffing the static reachable set against run observations."""

    #: Total call sites registered as reachable from an entry.
    reachable_total: int
    #: Reachable sites that were actually covered in some observation.
    reached_total: int
    #: Sites that are still blocking fuzz progress (see :attr:`blockers`).
    gap_total: int
    #: Blockers sorted by fuzz priority (shortest path, biggest uncovered
    #: function first).
    blockers: tuple[FuzzBlocker, ...]


def _callsite_ids_from_observation(obs: RunObservation) -> tuple[str, ...]:
    """Extract callsite-like evidence refs an observation was watching."""
    return tuple(
        ref
        for ref in obs.evidence_refs
        if isinstance(ref, str) and ref.startswith(_CALLSITE_ID_PREFIX)
    )


def _distance(ref: TargetRef) -> int:
    """Entry->callsite path length, or :data:`UNKNOWN_DISTANCE`."""
    if ref.path_resolved:
        # The path tuple names functions along entry..callsite; the number
        # of edges is len(path) - 1 when the callsite function is the last
        # element, but we keep the path length itself as a coarse distance
        # signal -- callers only need ordering, not exact edge counts.
        return max(0, len(ref.entry_to_callsite_path) - 1)
    return UNKNOWN_DISTANCE


def _classify(
    ref: TargetRef,
    observations_for_site: Sequence[RunObservation],
) -> str:
    """Decide the blocker reason for a single reachable ref."""
    if not observations_for_site:
        # No observation ever watched this site: we cannot claim the entry
        # ran. Treat as entry-level blocker (no coverage signal at all).
        return BLOCKER_ENTRY_NOT_REACHED

    # If ANY observation for this site reached the callsite AND classified it
    # as condition-not-met, this is a "we were here but could not fire the
    # bug" soft blocker.
    for obs in observations_for_site:
        if obs.callsite_reached is True and (
            obs.callsite_rejection_reason == REASON_CONDITION_NOT_MET
        ):
            return BLOCKER_CONDITION_NOT_MET

    # Not reached in any observation: did the entry even run?
    entry_ever_reached = any(obs.entry_reached is True for obs in observations_for_site)
    if entry_ever_reached:
        # Entry ran, enclosing function still not covered.
        return BLOCKER_CALLSITE_NOT_REACHED
    # Entry never ran (or format was rejected): the blocker is upstream.
    return BLOCKER_ENTRY_NOT_REACHED


def analyze_coverage_gap(
    reachable_refs: Iterable[TargetRef],
    observations: Iterable[RunObservation],
    *,
    function_sizes: dict[str, int] | None = None,
) -> CoverageGapReport:
    """Diff the static reachable set against observed runs.

    Parameters
    ----------
    reachable_refs:
        Every :class:`TargetRef` the Batch B registry considers reachable
        from some harness entry.
    observations:
        Post-run observations (Batch C). Each observation's ``evidence_refs``
        that look like ``cs-...`` are treated as the call sites that episode
        was watching.
    function_sizes:
        Optional ``enclosing_function -> function size (lines / BBs)`` map.
        Used as a tie-breaker: among blockers at the same entry distance,
        the bigger uncovered function ranks first. Unknown sizes rank 0.
    """
    refs = list(reachable_refs)
    obs_list = list(observations)
    sizes = function_sizes or {}

    # Group observations by the callsite id they were watching.
    by_site: dict[str, list[RunObservation]] = {}
    reached_ids: set[str] = set()
    for obs in obs_list:
        for csid in _callsite_ids_from_observation(obs):
            by_site.setdefault(csid, []).append(obs)
            if obs.callsite_reached is True:
                reached_ids.add(csid)

    blockers: list[FuzzBlocker] = []
    reached_count = 0
    for ref in refs:
        csid = ref.stable_callsite_id
        site_obs = by_site.get(csid, ())
        if csid in reached_ids:
            reached_count += 1
            # Even a reached site can be a soft blocker if every episode that
            # reached it still failed to fire the condition.
            reason = _classify(ref, site_obs)
            if reason == BLOCKER_CONDITION_NOT_MET:
                blockers.append(
                    FuzzBlocker(
                        callsite_id=csid,
                        enclosing_function=ref.enclosing_function,
                        blocker_reason=reason,
                        distance_from_entry=_distance(ref),
                    )
                )
            continue

        reason = _classify(ref, site_obs)
        blockers.append(
            FuzzBlocker(
                callsite_id=csid,
                enclosing_function=ref.enclosing_function,
                blocker_reason=reason,
                distance_from_entry=_distance(ref),
            )
        )

    # Priority sort: shortest entry distance first; unknown distance sinks to
    # the bottom. Within a distance bucket, larger uncovered function first.
    def _sort_key(b: FuzzBlocker) -> tuple[int, int, str]:
        dist = b.distance_from_entry
        dist_bucket = 1 if dist == UNKNOWN_DISTANCE else 0
        size = int(sizes.get(b.enclosing_function, 0))
        return (dist_bucket, dist, -size, b.callsite_id)

    blockers.sort(key=_sort_key)

    return CoverageGapReport(
        reachable_total=len(refs),
        reached_total=reached_count,
        gap_total=len(blockers),
        blockers=tuple(blockers),
    )
