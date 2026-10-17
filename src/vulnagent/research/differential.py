"""Stage differential: differential testing oracle skeleton.

0-days often surface when two parsers disagree on the same input. This module
defines the differential oracle: run the input through two parsers, compare
their outcomes, and flag disagreement as a lead. It is a pure comparison
policy; it does not execute binaries — the harness plugs in the two runners.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["DifferentialResult", "compare_parsers"]


@dataclass(frozen=True, slots=True)
class DifferentialResult:
    input_hash: str
    parser_a_exit: int
    parser_b_exit: int
    disagreement: bool
    note: str


def compare_parsers(
    input_data: bytes,
    *,
    parser_a_exit: int,
    parser_b_exit: int,
) -> DifferentialResult:
    """Compare two parser outcomes on the same input.

    A disagreement (one crashes, the other does not) is a differential lead.
    """
    import hashlib
    h = hashlib.sha256(input_data).hexdigest()[:16]
    disagree = parser_a_exit != parser_b_exit
    note = (
        f"a exited {parser_a_exit}, b exited {parser_b_exit}"
        if disagree else "both agree"
    )
    return DifferentialResult(
        input_hash=h,
        parser_a_exit=parser_a_exit,
        parser_b_exit=parser_b_exit,
        disagreement=disagree,
        note=note,
    )
