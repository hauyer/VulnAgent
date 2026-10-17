"""Stage V-x: crash reproducibility stability (roadmap §7 VI-3).

A crash that reproduces 1 out of 100 runs is not a confidence signal — it is
flaky. This module re-runs a crash artifact K times and computes the crash
rate. Only a high-repro rate earns ``reproducible``; anything below the
threshold is flagged ``uncertain`` so it never quietly becomes a CONFIRMED
candidate.

It is a deterministic gate helper; it does not run the binary itself — it
consumes the list of per-run outcomes the harness produced.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["ReproStability", "assess_stability"]


@dataclass(frozen=True, slots=True)
class ReproStability:
    cluster_id: str
    runs: int
    crashes: int
    crash_rate: float
    stable: bool
    verdict: str  # reproducible | uncertain


def assess_stability(
    cluster_id: str,
    run_outcomes: list[bool],
    *,
    min_rate: float = 0.8,
) -> ReproStability:
    """Assess reproducibility of one crash cluster.

    Args:
        cluster_id: the crash cluster being assessed.
        run_outcomes: per-run crash results (True = crashed).
        min_rate: minimum crash rate to call it reproducible.

    Returns:
        A ReproStability record with the computed rate and verdict.
    """
    runs = len(run_outcomes)
    if runs == 0:
        return ReproStability(
            cluster_id=cluster_id, runs=0, crashes=0,
            crash_rate=0.0, stable=False, verdict="uncertain",
        )
    crashes = sum(1 for r in run_outcomes if r)
    rate = crashes / runs
    stable = rate >= min_rate
    return ReproStability(
        cluster_id=cluster_id,
        runs=runs,
        crashes=crashes,
        crash_rate=round(rate, 4),
        stable=stable,
        verdict="reproducible" if stable else "uncertain",
    )
