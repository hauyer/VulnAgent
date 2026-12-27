"""Tests for ``vulnagent.research.coverage_gap_analyzer``.

Pins the diff between the static reachable call-site set (Batch B registry)
and the post-run observations (Batch C): reachable-but-not-reached sites must
surface as :class:`FuzzBlocker` with the correct reason and priority order.
"""

from __future__ import annotations

from vulnagent.research.coverage_gap_analyzer import (
    BLOCKER_CALLSITE_NOT_REACHED,
    BLOCKER_CONDITION_NOT_MET,
    BLOCKER_ENTRY_NOT_REACHED,
    UNKNOWN_DISTANCE,
    analyze_coverage_gap,
)
from vulnagent.research.run_observation import (
    REASON_CONDITION_NOT_MET,
    RunObservation,
)
from vulnagent.research.target_ref import TargetRef, stable_callsite_id


def _ref(
    csid: str,
    *,
    enclosing: str = "parse",
    path: tuple[str, ...] = ("LLVMFuzzerTestOneInput", "parse"),
) -> TargetRef:
    return TargetRef(
        source_location=f"src/{enclosing}.c:10",
        stable_callsite_id=csid,
        enclosing_function=enclosing,
        callee_name="memcpy",
        file=f"src/{enclosing}.c",
        line=10,
        column=5,
        file_hash="deadbeef",
        source_snapshot_id="snap-1",
        entry_api="LLVMFuzzerTestOneInput",
        entry_to_callsite_path=path,
    )


def _five_refs() -> list[TargetRef]:
    refs = []
    for i in range(5):
        csid = stable_callsite_id(
            source_snapshot_id="snap-1",
            file_path=f"src/f{i}.c",
            file_hash="h",
            enclosing_function=f"fn{i}",
            callee_name="memcpy",
            line_start=10 + i,
            line_end=10 + i,
        )
        refs.append(_ref(csid, enclosing=f"fn{i}"))
    return refs


def test_gap_is_reachable_but_not_reached() -> None:
    """5 call sites: 3 reached, 2 not -> gap is exactly the 2 not reached."""
    refs = _five_refs()
    reached_ids = {refs[0].stable_callsite_id, refs[1].stable_callsite_id,
                   refs[2].stable_callsite_id}

    observations = [
        RunObservation(
            entry_reached=True,
            callsite_reached=True,
            target_fault=True,
            evidence_refs=tuple(reached_ids),
        )
    ]

    report = analyze_coverage_gap(refs, observations)

    assert report.reachable_total == 5
    assert report.reached_total == 3
    gap_ids = {b.callsite_id for b in report.blockers}
    expected_gap = {refs[3].stable_callsite_id, refs[4].stable_callsite_id}
    assert gap_ids == expected_gap
    assert report.gap_total == 2


def test_blocker_reason_entry_not_reached_when_entry_did_not_run() -> None:
    refs = _five_refs()
    missing = refs[0]
    # The entry itself never ran for this site.
    observations = [
        RunObservation(
            entry_reached=False,
            entry_rejection_reason="entry_not_reached",
            callsite_reached=False,
            callsite_rejection_reason="callsite_not_reached",
            evidence_refs=(missing.stable_callsite_id,),
        )
    ]
    report = analyze_coverage_gap(refs, observations)
    blocker = next(b for b in report.blockers if b.callsite_id == missing.stable_callsite_id)
    assert blocker.blocker_reason == BLOCKER_ENTRY_NOT_REACHED


def test_blocker_reason_callsite_not_reached_when_entry_ran() -> None:
    refs = _five_refs()
    missing = refs[0]
    observations = [
        RunObservation(
            entry_reached=True,
            callsite_reached=False,
            callsite_rejection_reason="callsite_not_reached",
            evidence_refs=(missing.stable_callsite_id,),
        )
    ]
    report = analyze_coverage_gap(refs, observations)
    blocker = next(b for b in report.blockers if b.callsite_id == missing.stable_callsite_id)
    assert blocker.blocker_reason == BLOCKER_CALLSITE_NOT_REACHED


def test_condition_not_met_is_a_soft_blocker_when_site_was_reached() -> None:
    refs = _five_refs()
    soft = refs[0]
    observations = [
        RunObservation(
            entry_reached=True,
            callsite_reached=True,
            callsite_rejection_reason=REASON_CONDITION_NOT_MET,
            target_fault=False,
            evidence_refs=(soft.stable_callsite_id,),
        )
    ]
    report = analyze_coverage_gap(refs, observations)
    # This site WAS counted as reached, but still surfaces as a soft blocker.
    assert report.reached_total == 1
    blocker = next(b for b in report.blockers if b.callsite_id == soft.stable_callsite_id)
    assert blocker.blocker_reason == BLOCKER_CONDITION_NOT_MET


def test_priority_sort_shortest_path_first_then_bigger_function() -> None:
    # Two blockers: a long-path small function, and a short-path big function.
    short = _ref("cs-short", enclosing="bigfn", path=("entry", "mid", "bigfn"))
    long = _ref("cs-long", enclosing="smallfn", path=("entry", "a", "b", "c", "smallfn"))
    observations = [
        RunObservation(entry_reached=True, callsite_reached=False,
                       evidence_refs=("cs-short", "cs-long"))
    ]
    report = analyze_coverage_gap(
        [short, long],
        observations,
        function_sizes={"bigfn": 500, "smallfn": 20},
    )
    # short path (2 edges) must rank ahead of long path (4 edges).
    assert report.blockers[0].callsite_id == "cs-short"
    assert report.blockers[1].callsite_id == "cs-long"


def test_unresolved_path_sinks_to_bottom() -> None:
    resolved = _ref("cs-resolved", enclosing="fn", path=("entry", "fn"))
    unresolved = TargetRef(
        source_location="src/x.c:1",
        stable_callsite_id="cs-unresolved",
        enclosing_function="deepfn",
        callee_name="memcpy",
        file="src/x.c",
        line=1,
        column=1,
        file_hash="h",
        source_snapshot_id="snap-1",
        entry_to_callsite_path=(),  # unresolved
    )
    observations = [
        RunObservation(entry_reached=True, callsite_reached=False,
                       evidence_refs=("cs-resolved", "cs-unresolved"))
    ]
    report = analyze_coverage_gap([resolved, unresolved], observations)
    assert report.blockers[0].callsite_id == "cs-resolved"
    assert report.blockers[1].callsite_id == "cs-unresolved"
    assert report.blockers[1].distance_from_entry == UNKNOWN_DISTANCE
