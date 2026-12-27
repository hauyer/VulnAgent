"""R1 acceptance tests: read-only function-level frontier projection."""

from __future__ import annotations

from vulnagent.research.localized_candidates import (
    DangerSiteFact,
    EntryFact,
    LocalizationFacts,
    build_function_frontier,
    build_static_candidates,
)


def _facts() -> LocalizationFacts:
    return LocalizationFacts(
        call_graph={
            "entry_a": ("func_a",),
            "func_a": ("memcpy", "system"),
            "entry_b": ("func_b",),
            "func_b": ("strcpy",),
        },
        entries=(
            EntryFact(name="entry_a", file="a.c", line=1, external=True),
            EntryFact(name="entry_b", file="b.c", line=2, external=True),
        ),
        sites=(
            DangerSiteFact("s1", "func_a", "memcpy", "a.c", 10),
            DangerSiteFact("s2", "func_a", "system", "a.c", 20),
            DangerSiteFact("s3", "func_b", "strcpy", "b.c", 30),
        ),
        control_conditions={"func_a": ("if (len > cap) guard",)},
    )


def _candidates():
    candidates, _ = build_static_candidates(_facts())
    return candidates


def test_groups_by_enclosing_and_keeps_back_pointers() -> None:
    candidates = _candidates()
    frontier = build_function_frontier(candidates)
    by_function = {entry.function: entry for entry in frontier.entries}

    assert set(by_function) == {"func_a", "func_b"}
    assert len(by_function["func_a"].candidate_ids) == 2
    assert len(by_function["func_b"].candidate_ids) == 1
    assert frontier.total_candidates == len(candidates)
    assert frontier.total_functions == 2
    assert frontier.truncated_functions == 0
    assert frontier.coverage_known is False
    assert all(entry.coverage_gap == "unknown" for entry in frontier.entries)


def test_top_score_is_max_of_group_and_order_is_deterministic() -> None:
    candidates = _candidates()
    first = build_function_frontier(candidates, top_n=1)
    second = build_function_frontier(candidates, top_n=1)

    assert first.entries == second.entries
    assert len(first.entries) == 1
    assert first.truncated_functions == 1

    by_id = {candidate.candidate_id: candidate for candidate in candidates}
    entry = first.entries[0]
    expected = max(by_id[cid].ranking_score for cid in entry.candidate_ids)
    assert entry.top_score == round(expected, 6)
    assert entry.sink_tiers
    assert entry.reachability


def test_coverage_gap_is_known_only_when_coverage_is_known() -> None:
    candidates = _candidates()
    frontier = build_function_frontier(
        candidates, covered={"func_a"}, top_n=10,
    )
    by_function = {entry.function: entry for entry in frontier.entries}

    assert frontier.coverage_known is True
    assert by_function["func_a"].coverage_gap == "covered"
    assert by_function["func_b"].coverage_gap == "uncovered"


def test_projection_does_not_mutate_candidates_or_scores() -> None:
    candidates = _candidates()
    before = [(c.candidate_id, c.ranking_score) for c in candidates]
    build_function_frontier(candidates, covered={"func_a"}, top_n=10)
    after = [(c.candidate_id, c.ranking_score) for c in candidates]
    assert before == after


def test_to_dict_is_json_friendly() -> None:
    payload = build_function_frontier(_candidates(), top_n=2).to_dict()
    assert set(payload) == {
        "entries",
        "total_functions",
        "total_candidates",
        "top_n",
        "truncated_functions",
        "coverage_known",
    }
    entry = payload["entries"][0]
    assert isinstance(entry["candidate_ids"], list)
    assert isinstance(entry["sink_tiers"], list)
    assert isinstance(entry["locations"], list)
