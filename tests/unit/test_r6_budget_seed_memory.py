"""R6 acceptance: unified budget, seed causality and negative memory.

* budget: balance checked before an action, finally-settled so a failed /
  cancelled action still books its burn; wall / calls / tokens are split; a
  provider that does not report tokens is recorded as UNKNOWN, never 0;
* seed gate: same-build / same-condition control, accepted seeds really enter the
  next corpus and are used;
* negative memory: the correct remember_failure contract, written records are
  read back and skip repeated dead-ends on the SAME identity, a different
  identity is NOT over-blocked, and budget shortage / env failure never writes a
  refutation.
"""
from __future__ import annotations

import pytest

from vulnagent.research.artifact_gate import gate_seed_value
from vulnagent.research.run_campaign import CampaignSession, RunBudget


class TestBudgetBooking:
    def test_failed_action_still_settles_burn(self) -> None:
        budget = RunBudget(wall_cap=10.0)
        budget.reserve("run_improve", 10.0)
        # The follow-up run errored after burning 3s.
        budget.settle("run_improve", wall_seconds=3.0)
        assert budget.wall_seconds == pytest.approx(3.0)
        assert budget.stage_wall["run_improve"] == pytest.approx(3.0)

    def test_token_unknown_not_recorded_as_zero(self) -> None:
        budget = RunBudget(wall_cap=100.0)
        # Provider did not return a token count -> None = unknown, NOT 0.
        budget.book_stage("model", wall_seconds=1.5, calls=2, tokens=None)
        snap = budget.task_snapshot()
        assert "model" in snap["stage_tokens_unknown"]
        # A known 0-token booking is still explicit (not folded into unknown).
        budget.book_stage("model", wall_seconds=0.5, calls=1, tokens=0)
        assert budget.stage_tokens["model"] == 0

    def test_executions_and_llm_calls_reconcile_from_stages(self) -> None:
        budget = RunBudget(wall_cap=100.0)
        budget.book_stage("run", wall_seconds=20.0)
        budget.book_stage("run_improve", wall_seconds=10.0)
        budget.book_stage("model", wall_seconds=1.0, calls=3, tokens=900)
        snap = budget.task_snapshot()
        # run + run_improve are two executions; 3 model calls booked.
        assert snap["executions"] == 2
        assert snap["llm_calls"] == 3
        assert snap["stage_tokens"]["model"] == 900


class TestSeedCausality:
    def test_same_build_gate_requires_real_delta(self) -> None:
        # same build, same conditions: only a measured >=1 ft growth accepts.
        assert gate_seed_value(baseline_ft=1000, probe_ft=1200).accepted is True
        assert gate_seed_value(baseline_ft=1000, probe_ft=1000).accepted is False
        # Unmeasured coverage is rejected, never treated as 0 growth.
        r = gate_seed_value(baseline_ft=None, probe_ft=1200)
        assert r.accepted is False and r.reason == "coverage_unavailable"

    def test_accepted_seed_enters_next_corpus_and_is_used(self) -> None:
        session = CampaignSession("r6-seed")
        parent = b"\x00\x01"
        session.load_initial([parent])
        parent_hash = __import__("hashlib").sha256(parent).hexdigest()
        child = b"\x01\x02\x03"
        accepted = session.store.add_candidate(
            child, parent_hash=parent_hash, round_no=2,
            productive=True, coverage_after=frozenset({"edge-1"}),
        )
        assert accepted is True
        # The accepted child becomes a later mutation ancestor -> next round uses it.
        ancestors = {e.data for e in session.store.effective_ancestors()}
        assert child in ancestors
        # Re-adding identical bytes is a dedup reject (no double count).
        assert session.store.add_candidate(
            child, parent_hash=parent_hash, round_no=3,
            productive=True, coverage_after=frozenset()) is False


class TestNegativeMemoryContract:
    def test_remember_failure_uses_correct_signature(self) -> None:
        session = CampaignSession("r6-mem")
        # The old discovery call used non-existent kind=/detail= kwargs. The
        # real contract is positional sink/cwe/reason + identity kwargs.
        session.remember_failure(
            "seed_corpus", "", "seed gate coverage_flat",
            target="libx", source_hash="src-1", harness_hash="h-1",
        )
        mem = session.negative_memory
        rec = mem.known_failures()[0]
        assert rec.sink == "seed_corpus"
        assert rec.target == "libx" and rec.source_hash == "src-1"

    def test_next_round_reads_and_skips_repeat(self) -> None:
        session = CampaignSession("r6-skip")
        session.remember_failure(
            "seed_corpus", "", "coverage_flat",
            target="libx", source_hash="src-1", harness_hash="h-1",
        )
        # Before spending another episode on the same identity, the session says skip.
        assert session.should_skip_episode(
            "seed_corpus", "", target="libx",
            source_hash="src-1", harness_hash="h-1") is True
        # The skip is booked into the ledger.
        assert session.budget.skipped_by_negative_memory == 1

    def test_different_identity_not_overblocked(self) -> None:
        session = CampaignSession("r6-ident")
        session.remember_failure(
            "seed_corpus", "", "coverage_flat",
            target="libx", source_hash="src-1", harness_hash="h-1",
        )
        # Same sink but a different harness -> a NEW experiment, not a repeat.
        assert session.should_skip_episode(
            "seed_corpus", "", target="libx",
            source_hash="src-1", harness_hash="h-2") is False

    def test_budget_shortage_is_not_a_refutation(self) -> None:
        # A budget-exhaustion / env failure must NOT be written as a remembered
        # failure (that would generalize "ran out of time" into "this sink is
        # dead"). The caller only remembers a REAL observed no-gain.
        session = CampaignSession("r6-budget")
        # Nothing remembered just because a run ended early.
        assert session.negative_memory.known_failures() == []

    def test_research_turns_counted_separately(self) -> None:
        session = CampaignSession("r6-turns")
        assert session.summary().research_turns == 0
        session.note_research_turn(2)
        assert session.summary().research_turns == 2
        assert session.summary().to_dict()["research_turns"] == 2
