"""Interactive candidates must outrank the heuristic tail in one entry.

The 2026-12-09 uncovered20 run exported 3,809 findings of which only 314 came
from the interactive browser; 3,495 were heuristic tail rows (``hint_pair``,
``title_token_fallback`` ...) produced purely because ``tail_fallback_cap=-1``
means "unlimited". Entries whose interaction returned fewer than five
candidates therefore handed their Top-5 slots to pairs the model never looked
at, and ``at_k@5`` collapsed to 1/20 advisories.
"""

from __future__ import annotations

import inspect

from vulnagent.benchmark.course_vulngym_batch import (
    INTERACTIVE_TAIL_RESERVE,
    CourseVulnGymBatchRunner,
    effective_tail_cap_for,
    merge_interactive_and_tail,
)
from vulnagent.benchmark.vulngym.interactive_adapter import (
    _rank_interactive_findings_for_top_k,
)


def _finding(file: str, line: int, origin: str) -> dict:
    return {
        "origin": origin,
        "entry_point": {"file": file, "line": line},
        "critical_operation": {"file": file, "line": line + 1},
    }


def test_interactive_candidates_hold_every_top_slot() -> None:
    interactive = [
        _finding(f"src/f{i}.ts", 10, "interactive_code_browser:top_down_entry")
        for i in range(3)
    ]
    tail = [_finding(f"src/t{i}.ts", 20, "hint_pair") for i in range(50)]
    merged, stats = merge_interactive_and_tail(
        interactive, tail, tail_cap=4, max_findings=200)
    assert [item["origin"] for item in merged[:3]] == [item["origin"] for item in interactive]
    assert stats["n_interactive_kept"] == 3
    assert stats["n_tail_kept"] == 4
    assert len(merged) == 7


def test_unlimited_tail_still_lands_after_interactive() -> None:
    interactive = [_finding("src/a.ts", 1, "interactive_code_browser:dual_consensus")]
    tail = [_finding(f"src/t{i}.ts", 20, "title_token_fallback") for i in range(30)]
    merged, stats = merge_interactive_and_tail(
        interactive, tail, tail_cap=-1, max_findings=200)
    assert merged[0]["origin"].startswith("interactive_code_browser")
    assert stats["n_tail_kept"] == 30
    assert len(merged) == 31


def test_tail_duplicates_of_interactive_pairs_are_not_counted_twice() -> None:
    interactive = [_finding("src/a.ts", 1, "interactive_code_browser:top_down_entry")]
    duplicate = dict(interactive[0], origin="hint_pair")
    merged, stats = merge_interactive_and_tail(
        interactive, [duplicate], tail_cap=-1, max_findings=200)
    assert len(merged) == 1
    assert stats["n_tail_kept"] == 0


def test_max_findings_truncates_the_tail_not_the_interaction() -> None:
    interactive = [
        _finding(f"src/i{i}.ts", 5, "interactive_code_browser:bottom_up_sink")
        for i in range(5)
    ]
    tail = [_finding(f"src/t{i}.ts", 9, "hint_pair") for i in range(20)]
    merged, _ = merge_interactive_and_tail(
        interactive, tail, tail_cap=-1, max_findings=6)
    assert len(merged) == 6
    assert all(item["origin"].startswith("interactive") for item in merged[:5])


def test_default_cap_stays_unlimited_outside_interactive_mode() -> None:
    assert effective_tail_cap_for(
        configured=-1, localization_mode="window", interactive_candidates=3) == -1
    assert effective_tail_cap_for(
        configured=-1,
        localization_mode="interactive_code_browser",
        interactive_candidates=3,
    ) == INTERACTIVE_TAIL_RESERVE
    # A browser failure must not be turned into an empty submission.
    assert effective_tail_cap_for(
        configured=-1,
        localization_mode="interactive_code_browser",
        interactive_candidates=0,
    ) == -1


def test_explicit_cap_always_wins() -> None:
    for mode in ("window", "interactive_code_browser"):
        assert effective_tail_cap_for(
            configured=0, localization_mode=mode, interactive_candidates=2) == 0
        assert effective_tail_cap_for(
            configured=7, localization_mode=mode, interactive_candidates=2) == 7


def test_constructor_default_is_unchanged_for_cli_compatibility() -> None:
    signature = inspect.signature(CourseVulnGymBatchRunner.__init__)
    assert signature.parameters["tail_fallback_cap"].default == -1


def test_batch_method_matches_the_pure_helper() -> None:
    batch = object.__new__(CourseVulnGymBatchRunner)
    batch.tail_fallback_cap = -1
    batch.localization_mode = "interactive_code_browser"
    assert batch.effective_tail_fallback_cap(
        interactive_candidates=4) == INTERACTIVE_TAIL_RESERVE
    batch.localization_mode = "window"
    assert batch.effective_tail_fallback_cap(interactive_candidates=4) == -1


def test_branch_pairs_are_reranked_ahead_of_derived_expansions() -> None:
    """The dual path now applies the same lossless ranker as the single path."""
    validated = [
        _finding("src/gateway.ts", 134, "interactive_code_browser:graph_mitm"),
        _finding("src/gateway.ts", 261, "interactive_code_browser:enclosing_sink_anchor"),
        _finding("src/hooks.ts", 15, "interactive_code_browser:caller_backtrack_hop1"),
        _finding("src/devices.ts", 97, "interactive_code_browser:top_down_entry"),
        _finding("src/device-pairing.ts", 346, "interactive_code_browser:bottom_up_sink"),
        _finding("src/devices.ts", 105, "interactive_code_browser:dual_consensus"),
    ]
    ranked = _rank_interactive_findings_for_top_k(validated)
    assert len(ranked) == len(validated)  # lossless
    top5_origins = [item["origin"] for item in ranked[:5]]
    assert "interactive_code_browser:top_down_entry" in top5_origins
    assert "interactive_code_browser:bottom_up_sink" in top5_origins
    assert ranked[0]["origin"] != "interactive_code_browser:graph_mitm"