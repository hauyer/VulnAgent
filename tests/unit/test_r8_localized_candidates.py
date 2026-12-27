"""R8 acceptance tests: convergent localization candidates.

All ports are fake / deterministic. No real model, no network, no Docker.
Covers:
  * unreachable entry x sink cartesian combos are filtered;
  * kept candidates carry propagation path / control conditions / rationale;
  * per-target Top-K quota + interpretable ranking;
  * LLM picks structurally validated; hallucinated callsites / entries are
    rejected regardless of confidence;
  * the four ablation arms run and record comparable metrics;
  * the historical LLM 0/80 failure baseline is preserved and flagged dev-set.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vulnagent.research.localized_candidates import (
    CandidateBudget,
    DangerSiteFact,
    EntryFact,
    LocalizationFacts,
    REACH_UNKNOWN,
    REACH_UNREACHABLE,
    REACH_REACHABLE,
    boost_by_coverage,
    build_static_candidates,
    select_top_k,
    validate_llm_picks,
)


def _facts() -> LocalizationFacts:
    return LocalizationFacts(
        call_graph={
            "http_parse": ("parse_buf", "validate"),
            "parse_buf": ("memcpy",),
            "validate": ("strcmp",),
            "debug_only": ("memcpy",),
        },
        entries=(
            EntryFact(name="http_parse", file="http.c", line=10, external=True),
            EntryFact(name="debug_only", file="debug.c", line=5, external=False),
        ),
        sites=(
            DangerSiteFact("s1", "parse_buf", "memcpy", "parse.c", 42),
            DangerSiteFact("s2", "validate", "strcmp", "auth.c", 100),
            DangerSiteFact("s3", "debug_only", "memcpy", "debug.c", 5),
        ),
        control_conditions={"parse_buf": ("if (len > cap) guard",)},
        context_hints=frozenset({"parse.c"}),
    )


class TestCartesianFilter:
    def test_unreachable_sink_dropped(self) -> None:
        cands, dropped = build_static_candidates(_facts())
        # debug_only memcpy is reachable only from a non-external entry ->
        # no external input path -> dropped, not emitted.
        assert dropped == 1
        assert all(c.sink.enclosing != "debug_only" for c in cands)

    def test_kept_carries_propagation_path_and_conditions(self) -> None:
        cands, _ = build_static_candidates(_facts())
        bug = next(c for c in cands if c.sink.enclosing == "parse_buf")
        assert bug.reachability == REACH_REACHABLE
        # chain stops at the enclosing function; the dangerous callee is the leaf.
        assert bug.propagation_path == ("http_parse", "parse_buf")
        assert "guard" in bug.control_conditions[0]
        assert bug.ranking_score > 0.0
        # every factor is present and bounded
        for k in ("reachability", "input_control", "danger_convergence",
                  "context"):
            assert 0.0 <= bug.components[k] <= 1.0

    def test_no_entries_is_unknown_not_unreachable(self) -> None:
        facts = LocalizationFacts(
            call_graph={"a": ("memcpy",)},
            entries=(),
            sites=(DangerSiteFact("s1", "a", "memcpy", "a.c", 1),),
        )
        cands, dropped = build_static_candidates(facts)
        assert dropped == 0  # cannot call it unreachable
        assert cands[0].reachability == REACH_UNKNOWN


class TestTopKRanking:
    def test_quota_respected(self) -> None:
        facts = _facts()
        cands, dropped = build_static_candidates(facts)
        kept, report = select_top_k(cands, CandidateBudget(top_k=1),
                                   dropped_unreachable=dropped)
        assert len(kept) == 1
        assert report.kept == 1
        assert report.review_effort == 1
        assert report.truncated_to_quota == len(cands) - 1

    def test_ranking_puts_bug_first(self) -> None:
        cands, _ = build_static_candidates(_facts())
        # parse_buf memcpy (context hint + reachable) outranks strcmp.
        assert cands[0].sink.enclosing == "parse_buf"
        scores = [c.ranking_score for c in cands]
        assert scores == sorted(scores, reverse=True)

    def test_coverage_feedback_boosts_newly_reached(self) -> None:
        cands, _ = build_static_candidates(_facts())
        boosted = boost_by_coverage(cands, newly_covered=frozenset({"validate"}))
        # the strcmp site (enclosing=validate) was newly covered -> moves up.
        assert boosted[0].sink.enclosing == "validate"


class TestLLMCrossValidation:
    def test_valid_pick_accepted(self) -> None:
        facts = _facts()
        res = validate_llm_picks(
            [{"entry": "http_parse", "sink_file": "parse.c",
              "sink_line": 42, "sink_callee": "memcpy", "confidence": 0.9}],
            facts,
        )
        assert len(res.accepted) == 1
        assert res.unknown == ()
        assert res.accepted[0].origin == "llm"

    def test_hallucinated_file_rejected_despite_high_confidence(self) -> None:
        facts = _facts()
        res = validate_llm_picks(
            [{"entry": "http_parse", "sink_file": "nope.c",
              "sink_line": 999, "sink_callee": "memcpy", "confidence": 0.99}],
            facts,
        )
        # 0.99 confidence must NOT override a file that does not exist.
        assert res.accepted == ()
        assert len(res.unknown) == 1
        assert res.corrections

    def test_hallucinated_entry_rejected(self) -> None:
        facts = _facts()
        res = validate_llm_picks(
            [{"entry": "fake_handler", "sink_file": "parse.c",
              "sink_line": 42, "sink_callee": "memcpy"}],
            facts,
        )
        assert res.accepted == ()
        assert res.corrections

    def test_unreachable_model_sink_becomes_unknown_lead(self) -> None:
        facts = _facts()
        # model points at the debug_only memcpy (no external path)
        res = validate_llm_picks(
            [{"entry": "http_parse", "sink_file": "debug.c",
              "sink_line": 5, "sink_callee": "memcpy"}],
            facts,
        )
        # accepted but flagged unknown reachability, path unresolved
        assert len(res.accepted) == 1
        assert res.accepted[0].reachability == REACH_UNKNOWN
        assert res.accepted[0].propagation_path == ()


class TestDownstreamConsumer:
    def test_candidate_projects_to_hypothesis(self) -> None:
        cands, _ = build_static_candidates(_facts())
        bug = next(c for c in cands if c.sink.enclosing == "parse_buf")
        hyp = bug.to_hypothesis(task_id="t1")
        # R4 hypothesis queue consumes it; falsification is required.
        assert hyp.falsification
        assert hyp.callsite == "parse.c:42"
        assert hyp.reach_chain[0] == "http_parse"


class TestAblationAndBaseline:
    def test_four_arms_run_and_record(self) -> None:
        from experiments.ablation.r8_localization_ablation import run

        result = run()
        arms = {a["arm"]: a for a in result["arms"]}
        assert set(arms) == {
            "A_static_only", "B_model_raw",
            "C_static_plus_model_ranked", "D_full_feedback",
        }
        # same budget / facts
        assert result["budget_fairness"]["top_k"] == 3
        # arms A/C/D attach a real propagation path on the hit; B does not.
        assert arms["A_static_only"]["hit_path"]
        assert arms["C_static_plus_model_ranked"]["hit_path"]
        assert arms["B_model_raw"]["hit_path"] == []
        # cross-validation rejects the two hallucinated picks in C/D
        assert arms["C_static_plus_model_ranked"]["rejected_invalid"] == 2
        assert arms["D_full_feedback"]["rejected_invalid"] == 2
        # unreachable debug memcpy dropped in A/C/D
        assert arms["A_static_only"]["dropped_unreachable"] == 1
        # budget: model arms make 1 call each, pure static makes 0
        assert arms["A_static_only"]["llm_calls"] == 0
        for arm in ("B_model_raw", "C_static_plus_model_ranked",
                    "D_full_feedback"):
            assert arms[arm]["llm_calls"] == 1

    def test_zero_eighty_baseline_preserved(self) -> None:
        base = json.loads(
            (Path(__file__).resolve().parents[2]
             / "experiments" / "ablation" / "r8_baseline_0_80.json")
            .read_text(encoding="utf-8")
        )
        assert base["summary"]["llm_candidates"] == 80
        assert base["summary"]["llm_gt_matches"] == 0
        assert base["kept_not_deleted"] is True

    def test_dev_set_not_labeled_holdout(self) -> None:
        from experiments.ablation.r8_localization_ablation import run

        result = run()
        assert result["dataset_identity"] == "development_set_gt_aware"
        assert "frozen" in result["holdout"]
