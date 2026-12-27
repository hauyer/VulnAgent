"""Coverage-plateau early-stop and doubling time-budget decision for fuzz rounds.

Inspired by GitHub Security Lab ``seclab-taskflows-fuzzing``: each fuzz round
gets a per-round time budget that doubles every round until a cap, and the loop
stops early once adjacent coverage gains stay below a small epsilon for several
consecutive rounds — i.e. coverage has plateaued.

This module is a pure decision function. It never runs a fuzz engine, touches
the filesystem, or assumes what ``coverage_value`` means (edge-coverage count,
percentage, feature count, ...). The caller supplies per-round observations and
decides what to do with the returned recommendation; state across rounds lives
outside this module.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = [
    "FULL_COVERAGE_SOURCE",
    "SAMPLED_COVERAGE_SOURCE",
    "RoundObservation",
    "PlateauDecision",
    "should_stop_on_plateau",
    "next_time_budget_seconds",
]

#: Only measurements taken over the whole corpus may influence early stop.
#: Sub-sampled probes systematically under-report late growth, so feeding them
#: to the plateau rule would stop fuzzing earlier than the full data warrants.
FULL_COVERAGE_SOURCE = "full_corpus"
SAMPLED_COVERAGE_SOURCE = "sampled_subset"


@dataclass(frozen=True, slots=True)
class RoundObservation:
    """Outcome of one completed fuzz round.

    Attributes:
        round_index: zero-based index of the round.
        coverage_value: whatever coverage metric the caller tracks (ft count,
            coverage percentage, ...). The module treats it as opaque.
        wall_seconds: wall-clock time the round actually consumed.
        coverage_source: ``full_corpus`` for a whole-corpus measurement,
            ``sampled_subset`` for a fixed-size sub-sample. Defaults to
            ``full_corpus`` for callers that only ever measure the full corpus.
    """

    round_index: int
    coverage_value: float
    wall_seconds: float
    coverage_source: str = FULL_COVERAGE_SOURCE


@dataclass(frozen=True, slots=True)
class PlateauDecision:
    """Recommendation returned by :func:`should_stop_on_plateau`.

    Attributes:
        stop: whether the caller should stop fuzzing this target now.
        reason: machine-readable reason. ``insufficient_history`` means there
            are not yet enough observations to judge; ``plateau_detected``
            means the stop condition fired; otherwise progress is still being
            made.
        consecutive_flat_rounds: number of immediately preceding rounds whose
            adjacent coverage gain was below ``plateau_gain_pp``.
    """

    stop: bool
    reason: str
    consecutive_flat_rounds: int


def should_stop_on_plateau(
    observations: list[RoundObservation],
    *,
    plateau_gain_pp: float = 1.0,
    plateau_rounds: int = 2,
) -> PlateauDecision:
    """Decide whether fuzzing should stop because coverage has plateaued.

    Scans adjacent coverage gains from the most recent observation backwards.
    A gain (``coverage_value[i] - coverage_value[i-1]``) counts as "flat" when
    it is strictly smaller than ``plateau_gain_pp``. If the last
    ``plateau_rounds`` adjacent gains are all flat, recommend ``stop``.

    With fewer than two observations there is nothing to compare, so the
    decision is always ``continue`` with ``reason="insufficient_history"`` —
    the module does not invent a verdict on missing data. Only observations
    with ``coverage_source="full_corpus"`` participate in the gain scan; when
    fewer than two of those exist (e.g. only sampled probes were taken), the
    reason is ``insufficient_full_history`` and stopping is disabled.

    Args:
        observations: rounds completed so far, in chronological order.
        plateau_gain_pp: minimum adjacent gain (in whatever units the caller
            uses; documented as "percentage points" in the fuzzing playbook)
            for a round to count as "still progressing".
        plateau_rounds: how many consecutive flat gains must occur to declare a
            plateau.

    Returns:
        A :class:`PlateauDecision`. ``consecutive_flat_rounds`` counts flat
        gains ending at the newest observation, resetting at the first gain
        that clears the threshold.
    """
    if len(observations) < 2:
        return PlateauDecision(
            stop=False, reason="insufficient_history", consecutive_flat_rounds=0
        )

    # Sub-sampled points are excluded outright: a 400-unit sample can look
    # flat in the tail while the full corpus is still growing.
    full = [o for o in observations if o.coverage_source == FULL_COVERAGE_SOURCE]
    if len(full) < 2:
        return PlateauDecision(
            stop=False, reason="insufficient_full_history",
            consecutive_flat_rounds=0,
        )

    flat = 0
    # Walk from the newest adjacent pair backwards.
    for newer, older in zip(reversed(full), reversed(full[:-1])):
        gain = newer.coverage_value - older.coverage_value
        if gain < plateau_gain_pp:
            flat += 1
        else:
            break

    if flat >= plateau_rounds:
        return PlateauDecision(
            stop=True, reason="plateau_detected", consecutive_flat_rounds=flat
        )
    return PlateauDecision(
        stop=False, reason="progressing", consecutive_flat_rounds=flat
    )


def next_time_budget_seconds(
    round_index: int,
    *,
    base_seconds: float = 30.0,
    factor: float = 2.0,
    cap: float = 960.0,
) -> float:
    """Per-round fuzz time budget, doubling each round until ``cap``.

    Example defaults produce ``30 -> 60 -> 120 -> 240 -> 480 -> 960 -> 960 -> ...``.

    Args:
        round_index: zero-based round index (round 0 gets ``base_seconds``).
        base_seconds: budget for the first round.
        factor: geometric growth factor per round.
        cap: maximum budget; further rounds stay at this value.

    Returns:
        The wall-clock budget the caller should allocate to ``round_index``.
    """
    idx = max(0, round_index)
    return min(base_seconds * (factor ** idx), cap)
