"""Stage V-2: energy scheduler across fuzz faces (roadmap §6 V-2).

Distributes a fixed time budget across multiple fuzz targets / harness faces.
A face's weight is ``uncovered_sink_count * complexity_score``: faces with more
unreachable-but-aimable sinks and deeper functions get more energy. Faces that
are stalling get a penalty factor; newly productive faces get a bonus.

This is a deterministic, testable policy. It never runs fuzz itself — it
decides how the orchestrator should split the clock.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["FaceProfile", "allocate_budget"]


@dataclass(frozen=True, slots=True)
class FaceProfile:
    """One fuzz face to schedule time for."""

    name: str
    uncovered_sink_count: int
    complexity_score: int  # e.g. total lines of reachable-but-uncalled fns


def _weight(face: FaceProfile, *, stalling: bool, productive: bool) -> float:
    w = float(face.uncovered_sink_count * max(1, face.complexity_score))
    if stalling:
        w *= 0.5  # deprioritize faces that have stopped yielding
    if productive:
        w *= 1.5  # boost faces still discovering
    return max(w, 0.0)


def allocate_budget(
    faces: list[FaceProfile],
    total_seconds: int,
    *,
    stalling: set[str] | None = None,
    productive: set[str] | None = None,
) -> dict[str, int]:
    """Allocate ``total_seconds`` across faces proportional to their weight.

    Args:
        faces: the fuzz faces to schedule.
        total_seconds: total wall-clock budget to split.
        stalling: faces that have stalled (get a 0.5x penalty).
        productive: faces still discovering (get a 1.5x bonus).

    Returns:
        Mapping of face name -> allocated seconds. The sum equals total_seconds
        (rounded up so the largest face absorbs the rounding remainder).
    """
    if not faces or total_seconds <= 0:
        return {}
    stalling = stalling or set()
    productive = productive or set()
    weights = [
        _weight(f, stalling=(f.name in stalling), productive=(f.name in productive))
        for f in faces
    ]
    total_w = sum(weights)
    if total_w <= 0:
        # Uniform fallback if all weights collapse to zero.
        share = total_seconds // len(faces)
        return {f.name: share for f in faces}
    raw = [total_seconds * w / total_w for w in weights]
    allocated = [int(x) for x in raw]
    remainder = total_seconds - sum(allocated)
    # Give the remainder to the largest-weight face.
    if remainder > 0:
        biggest = max(range(len(faces)), key=lambda i: weights[i])
        allocated[biggest] += remainder
    return {f.name: allocated[i] for i, f in enumerate(faces)}
