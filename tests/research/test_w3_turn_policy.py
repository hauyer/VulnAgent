"""W3: the inter-turn decision component drives the next action from the last
Observation, and the shared corpus keeps parent -> gate -> store -> next-use.

Acceptance:
* a failed build/env -> STOP_BLOCKED (keeps log, does not generalize);
* budget exhaustion -> STOP_EXHAUSTED (under-observation, NOT a refutation);
* an observed target crash -> CONTINUE toward the independent verifier;
* target not effectively reached when improvement is available -> IMPROVE_HARNESS
  (the "after a failure, legitimately fix the harness/probe" path);
* the shared corpus records a parent and the accepted child becomes a later
  mutation ancestor.
"""
from __future__ import annotations

from vulnagent.research.coverage_layers import CoverageState
from vulnagent.research.hypothesis import Hypothesis
from vulnagent.research.mutator_corpus import CorpusStore, input_sha256
from vulnagent.research.turn_policy import EpisodeObservation, TurnAction, decide_next_turn


class TestTurnPolicy:
    def test_unavailable_coverage_allows_one_focus_after_real_lead_hit(self) -> None:
        hypothesis = Hypothesis(
            hypothesis_id="hyp-lead", cwe="CWE-415",
            target_sink="free", callsite="archive_entry.c:159",
            callsite_id="cs-lead", falsification="same-build counterexample",
        )
        obs = EpisodeObservation(
            round_no=1, coverage_state="unavailable",
            target_effectively_tested=True, callsite_reached=True,
            callsite_id="cs-lead", callsite_precision="file_attributed_function_hit",
            remaining_budget_s=900.0,
        )
        decision = decide_next_turn(
            obs, hypotheses=(hypothesis,), fuzz_available=True,
        )
        assert decision.action == TurnAction.FUZZ
        assert decision.hypothesis_id == "hyp-lead"
        assert "without inferring" in decision.reason or "unknown" in decision.reason

        stopped = decide_next_turn(
            obs, hypotheses=(hypothesis,), fuzz_available=True,
            unavailable_focus_attempted=True,
        )
        assert stopped.action == TurnAction.STOP_EXHAUSTED
        assert stopped.hypothesis_id == "hyp-lead"
        assert "coverage is unknown" in stopped.reason

    def test_unavailable_coverage_allows_one_lead_test_when_reach_is_unknown(self) -> None:
        hypothesis = Hypothesis(
            hypothesis_id="hyp-unknown", cwe="CWE-415",
            target_sink="free", callsite="archive_entry.c:159",
            callsite_id="cs-unknown", falsification="same-build counterexample",
        )
        obs = EpisodeObservation(
            round_no=1, coverage_state="unavailable",
            target_effectively_tested=None, callsite_reached=None,
            remaining_budget_s=900.0,
        )
        decision = decide_next_turn(
            obs, hypotheses=(hypothesis,), fuzz_available=True,
        )
        assert decision.action == TurnAction.FUZZ
        assert decision.hypothesis_id == "hyp-unknown"
        assert "reachability and coverage growth unknown" in decision.reason

        stopped = decide_next_turn(
            obs, hypotheses=(hypothesis,), fuzz_available=True,
            unavailable_focus_attempted=True,
        )
        assert stopped.action == TurnAction.STOP_EXHAUSTED
        assert "after the bounded focus attempt" in stopped.reason

    def test_build_failure_stops_blocked_not_refuted(self) -> None:
        d = decide_next_turn(EpisodeObservation(
            round_no=1, build_verdict="build_failed", coverage_state=CoverageState.ERROR,
            remaining_budget_s=100.0,
        ))
        assert d.action == TurnAction.STOP_BLOCKED
        assert "environment" in d.reason

    def test_budget_exhausted_stops_exhausted_not_refuted(self) -> None:
        d = decide_next_turn(EpisodeObservation(
            round_no=1, crashes=0, build_verdict="clean",
            coverage_state=CoverageState.OK, target_effectively_tested=True,
            remaining_budget_s=0.0,
        ))
        assert d.action == TurnAction.STOP_EXHAUSTED
        assert "under-observation" in d.reason or "exhausted" in d.reason

    def test_execution_gate_stops_with_task_reserve_remaining(self) -> None:
        decision = decide_next_turn(EpisodeObservation(
            round_no=1, remaining_budget_s=120.0,
            execution_budget_exhausted=True,
            harness_improvement_available=True,
        ))
        assert decision.action == TurnAction.STOP_EXHAUSTED
        assert decision.remaining_budget_s == 120.0
        assert "execution budget gate" in decision.reason

    def test_crash_continues_to_verification(self) -> None:
        d = decide_next_turn(EpisodeObservation(
            round_no=1, crashes=1, build_verdict="clean",
            coverage_state=CoverageState.OK, target_effectively_tested=True,
            remaining_budget_s=100.0,
        ))
        assert d.action == TurnAction.CONTINUE
        assert "Verification" in d.next_uses

    def test_target_not_reached_triggers_harness_improvement(self) -> None:
        d = decide_next_turn(EpisodeObservation(
            round_no=1, crashes=0, build_verdict="clean",
            coverage_state=CoverageState.OK, target_effectively_tested=False,
            harness_improvement_available=True, remaining_budget_s=100.0,
        ))
        assert d.action == TurnAction.IMPROVE_HARNESS

    def test_unknown_target_attribution_does_not_mean_unreached(self) -> None:
        d = decide_next_turn(EpisodeObservation(
            round_no=1, crashes=0, prev_ft=1000, current_ft=1000,
            coverage_state=CoverageState.OK, target_effectively_tested=None,
            target_attribution_state="unavailable",
            remaining_budget_s=100.0,
        ), fuzz_available=True)
        assert d.action == TurnAction.FUZZ
        assert "attribution is unknown" in d.reason

    def test_plateau_probes_seeds(self) -> None:
        d = decide_next_turn(EpisodeObservation(
            round_no=1, crashes=0, prev_ft=5000, current_ft=5050,
            build_verdict="clean", coverage_state=CoverageState.OK,
            target_effectively_tested=True, remaining_budget_s=100.0,
        ))
        assert d.action == TurnAction.PROBE_SEED

    def test_healthy_growth_continues(self) -> None:
        d = decide_next_turn(EpisodeObservation(
            round_no=1, crashes=0, prev_ft=5000, current_ft=8000,
            build_verdict="clean", coverage_state=CoverageState.OK,
            target_effectively_tested=True, remaining_budget_s=100.0,
        ))
        assert d.action == TurnAction.CONTINUE


class TestSharedSeedChain:
    def test_parent_gate_store_next_use(self) -> None:
        store = CorpusStore()
        parent = b"\x00\x01"
        store.load_existing([parent])
        parent_hash = input_sha256(parent)
        child = b"\x01\x01"
        accepted = store.add_candidate(
            child, parent_hash=parent_hash, round_no=1,
            productive=True, coverage_after=frozenset({"f1"}),
        )
        assert accepted is True
        child_hash = input_sha256(child)
        # The accepted child is a later mutation ancestor -> next round consumes it.
        ancestor_hashes = {e.data for e in store.effective_ancestors()}
        assert child in ancestor_hashes
        assert store.get(child_hash).parent_hash == parent_hash
        # Dedup: re-adding the same bytes is rejected.
        assert store.add_candidate(child, parent_hash=parent_hash, round_no=2,
                                   productive=True, coverage_after=frozenset()) is False
