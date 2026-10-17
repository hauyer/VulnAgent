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
from vulnagent.research.mutator_corpus import CorpusStore, input_sha256
from vulnagent.research.turn_policy import EpisodeObservation, TurnAction, decide_next_turn


class TestTurnPolicy:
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
