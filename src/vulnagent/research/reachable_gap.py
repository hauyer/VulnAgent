"""Static-reachable vs observed-coverage gap analysis (Fuzz Introspector consumer).

Given two caller-supplied callsite-id sets — ``reachable`` (call-graph reachable
from the configured entries) and ``observed`` (callsites actually hit by the
latest fuzz round) — this module computes the set-difference gap and classifies
why the uncovered side stays uncovered:

  * ``entry_unreachable``  — the callsite is not in the entry-reachable set at
    all: the input / harness cannot reach it. Fix the harness or the entry map,
    not the input recipe.
  * ``reached_not_triggered`` — the callsite IS statically reachable from the
    entry, yet the round never triggered it: a hypothesis / input recipe
    problem. Fix the fuzz inputs, not the harness.

Pure set algebra: no I/O, no ProgramModel / entry_map dependencies, no real
coverage collection. Callers feed real reachable/observed sets in.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["GapReport", "analyze_gap", "classify_blocker"]


@dataclass(frozen=True, slots=True)
class GapReport:
    """Result of diffing statically reachable callsites against observed coverage."""

    covered: set[str]
    """reachable ∩ observed: reached from the entry AND triggered this round."""

    reachable_not_covered: set[str]
    """reachable − observed: entry-reachable callsites the round never hit."""

    observed_unreachable: set[str]
    """observed − reachable: observed callsites outside the static reach set
    (harness mismatch, inline callbacks, or stale reach data — an anomaly
    signal, never silent)."""

    coverage_ratio: float
    """len(covered) / len(reachable). 0.0 when reachable is empty (no static
    denominator; treat as unknown, not full coverage)."""


def analyze_gap(reachable: set[str], observed: set[str]) -> GapReport:
    """Diff static reachability against the observed coverage snapshot.

    Args:
        reachable: callsite ids reachable from the configured entries.
        observed: callsite ids actually covered by the latest round.

    Returns:
        GapReport with covered / reachable_not_covered / observed_unreachable
        and the 0.0–1.0 coverage ratio.
    """
    covered = reachable & observed
    reachable_not_covered = reachable - observed
    observed_unreachable = observed - reachable
    ratio = len(covered) / len(reachable) if reachable else 0.0
    return GapReport(
        covered=set(covered),
        reachable_not_covered=set(reachable_not_covered),
        observed_unreachable=set(observed_unreachable),
        coverage_ratio=ratio,
    )


def classify_blocker(uncovered: set[str], entry_reachable: set[str]) -> str:
    """Classify why an uncovered callsite set is not being reached.

    Split every ``uncovered`` callsite:

      * not in ``entry_reachable``  -> the input cannot reach it at all
        (harness / entry-map problem);
      * in ``entry_reachable``      -> reachable statically but not triggered
        (hypothesis / input-recipe problem).

    Returns one of:

      * ``"none"``                — nothing uncovered;
      * ``"entry_unreachable"``   — all blockers are harness/entry problems;
      * ``"reached_not_triggered"`` — all blockers are input/hypothesis problems;
      * ``"mixed"``               — both classes present; the planner must fix
        harness and inputs together.
    """
    if not uncovered:
        return "none"
    not_reached = uncovered - entry_reachable
    reached_not_triggered = uncovered & entry_reachable
    if not_reached and reached_not_triggered:
        return "mixed"
    if not_reached:
        return "entry_unreachable"
    return "reached_not_triggered"
