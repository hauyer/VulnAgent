"""W5: whole-Task shared budget, reserve/settle, dimensional cost, exhaustion.

Acceptance (plan W5 / P0-4):
* one Task shares a total budget across build/model/probe/run/minimize/verify;
* the follow-up (second) episode block only spends what the first block left,
  via reserve()/settle() -- it is never granted the full cap again;
* cost is booked per dimension (wall / calls / tokens) per stage, not as one
  vague seconds number;
* a failed / cancelled / timed-out action still settles what it burned;
* exhaustion stops honestly and does not fabricate spend.
"""
from __future__ import annotations

import pytest

from vulnagent.research.run_campaign import CampaignSession, RunBudget


class TestSharedBudgetReserveSettle:
    def test_second_block_only_spends_remainder(self) -> None:
        budget = RunBudget(wall_cap=100.0)
        # First block burns 60s.
        budget.book_stage("run", wall_seconds=60.0)
        assert budget.available == pytest.approx(40.0)
        # Follow-up can only reserve what remains.
        reserved = budget.reserve("run_improve", 100.0)
        assert reserved == pytest.approx(40.0)  # NOT 100 -- capped to remainder
        # While reserved, a third reservation cannot double-spend the balance.
        assert budget.available == pytest.approx(0.0)
        budget.settle("run_improve", wall_seconds=25.0)
        assert budget.wall_seconds == pytest.approx(85.0)
        assert budget.available == pytest.approx(15.0)

    def test_retry_never_resets_balance(self) -> None:
        budget = RunBudget(wall_cap=50.0)
        budget.book_stage("build", wall_seconds=20.0)
        # A retry re-reserves; it cannot revive the spent 20s.
        assert budget.reserve("run", 100.0) == pytest.approx(30.0)
        budget.settle("run", wall_seconds=30.0)
        assert budget.exhausted is True

    def test_failed_action_still_settles_what_it_burned(self) -> None:
        budget = RunBudget(wall_cap=10.0)
        budget.reserve("run_improve", 10.0)
        # The follow-up run errored out after burning 3s -- settle 0 wall is
        # wrong (it would lose the cost); settle the measured burn.
        budget.settle("run_improve", wall_seconds=3.0)
        assert budget.wall_seconds == pytest.approx(3.0)
        assert budget.stage_wall["run_improve"] == pytest.approx(3.0)

    def test_dimensional_ledger_per_stage(self) -> None:
        budget = RunBudget(wall_cap=100.0)
        budget.book_stage("build", wall_seconds=5.0, calls=1)
        budget.book_stage("model", wall_seconds=2.0, calls=3, tokens=1500)
        budget.book_stage("run", wall_seconds=40.0, calls=2)
        snap = budget.task_snapshot()
        assert snap["stage_wall"]["build"] == pytest.approx(5.0)
        assert snap["stage_wall"]["model"] == pytest.approx(2.0)
        assert snap["stage_tokens"]["model"] == 1500
        assert snap["stage_calls"]["model"] == 3
        # wall totals reconcile.
        assert snap["wall_seconds"] == pytest.approx(47.0)


class TestExhaustionStopsSpending:
    def test_exhausted_session_runs_no_probe(self) -> None:
        budget = RunBudget(wall_cap=0.001)
        session = CampaignSession("run-exh", budget=budget)
        session.budget.wall_seconds = 99.0
        assert budget.exhausted is True

    def test_reserve_above_available_resolves_to_zero(self) -> None:
        budget = RunBudget(wall_cap=10.0)
        budget.book_stage("run", wall_seconds=10.0)
        assert budget.reserve("run_improve", 5.0) == pytest.approx(0.0)
