"""Stage P1-2: object-lifecycle operation sequences (roadmap 2026-10-14 P1-2).

Format-valid seeds are right for parsers, but UAF / double-free bugs need an
ordered API sequence, not bytes. This module generates explicit
``create -> mutate/read -> release -> subsequent use`` sequences that a harness
can replay. It only emits the plan; the harness must execute it (and the
ExperimentSpec records whether it did).
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["LifecycleStep", "generate_uaf_sequence", "generate_double_free_sequence"]


@dataclass(frozen=True, slots=True)
class LifecycleStep:
    op: str          # create | mutate | read | release | use_after
    target: str
    note: str = ""


def generate_uaf_sequence(obj: str = "obj") -> tuple[LifecycleStep, ...]:
    """create -> mutate -> read -> release -> use-after-release (UAF)."""
    return (
        LifecycleStep("create", obj, "allocate object"),
        LifecycleStep("mutate", obj, "populate fields"),
        LifecycleStep("read", obj, "use while live"),
        LifecycleStep("release", obj, "free object"),
        LifecycleStep("use_after", obj, "reference after free (UAF trigger)"),
    )


def generate_double_free_sequence(obj: str = "obj") -> tuple[LifecycleStep, ...]:
    """create -> release -> release again (double-free)."""
    return (
        LifecycleStep("create", obj, "allocate object"),
        LifecycleStep("release", obj, "first free"),
        LifecycleStep("release", obj, "second free (double-free trigger)"),
    )
