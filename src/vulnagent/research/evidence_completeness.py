"""Stage VI-x: evidence-chain completeness gate (roadmap §7 VI-3).

Before a crash cluster may even be considered for CONFIRMED, its evidence
chain must be complete. This gate requires the four anchors:

  * CRASH_LOG         — the sanitizer/fault log
  * STACK_TRACE       — the normalized stack
  * FUZZ_INPUT        — the reproducing input
  * reproducibility   — the cluster reproduces at a high rate (V-x gate)

Anything missing blocks the cluster from advancing. This is a pure function:
it reads what evidence a cluster carries and returns what is missing.
MODEL_REASONING_SUMMARY never counts as a primary anchor (Evidence First).
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["CompletenessResult", "check_cluster_completeness"]

#: The four anchors a crash cluster must carry before CONFIRMED consideration.
REQUIRED_ANCHORS = ("CRASH_LOG", "STACK_TRACE", "FUZZ_INPUT")


@dataclass(frozen=True, slots=True)
class CompletenessResult:
    complete: bool
    missing: tuple[str, ...] = ()
    note: str = ""


def check_cluster_completeness(
    evidence_types: set[str],
    *,
    reproducible: bool,
) -> CompletenessResult:
    """Check whether a crash cluster's evidence chain is complete.

    Args:
        evidence_types: evidence type tags the cluster already carries.
        reproducible: whether the cluster passed the stability gate.

    Returns:
        A CompletenessResult: complete=True only if all anchors are present and
        the cluster reproduces at a high rate.
    """
    missing = tuple(a for a in REQUIRED_ANCHORS if a not in evidence_types)
    if missing:
        return CompletenessResult(
            complete=False,
            missing=missing,
            note=f"missing evidence anchors: {', '.join(missing)}",
        )
    if not reproducible:
        return CompletenessResult(
            complete=False,
            missing=("reproducibility",),
            note="cluster does not reproduce at a high rate",
        )
    return CompletenessResult(
        complete=True,
        note="evidence chain complete; eligible for verification",
    )
