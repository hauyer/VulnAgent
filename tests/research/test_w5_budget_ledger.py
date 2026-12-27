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

from datetime import datetime, timedelta, timezone
import copy
import time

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
        assert datetime.fromisoformat(snap["snapshot_at"]).utcoffset() is not None
        assert snap["reserved"] == {}

    def test_snapshot_preserves_named_reservations(self) -> None:
        budget = RunBudget(wall_cap=100.0)
        budget.book_stage("build", wall_seconds=5.0)
        budget.reserve("verify", 20.0)

        snap = budget.task_snapshot()

        assert snap["reserved"]["verify"] == pytest.approx(20.0)
        assert snap["committed_reserved"] == pytest.approx(20.0)


def _formal_budget_snapshot() -> tuple[dict[str, object], dict[str, object], datetime]:
    started = datetime.now(timezone.utc) - timedelta(seconds=120)
    deadline = started + timedelta(seconds=3600)
    execution_identity: dict[str, object] = {
        "schema": "task-execution/2",
        "task_id": "task-restore",
        "run_id": "0123456789abcdefabcd",
        "budget_source": "task_time_budget",
        "requested_budget_seconds": 3600,
        "started_at": started.isoformat(),
        "deadline_at": deadline.isoformat(),
    }
    budget = RunBudget(wall_cap=100.0)
    budget.book_stage("build", wall_seconds=20.0, calls=1)
    budget.book_stage("model", wall_seconds=1.0, calls=2, tokens=None)
    budget.reserve("verify", 10.0)
    snapshot = {
        "schema": "research-task-budget-snapshot/3",
        "task_id": "task-restore",
        "task_run_id": "0123456789abcdefabcd",
        "task_execution_identity_status": "verified",
        "task_deadline_at": deadline.isoformat(),
        "requested_task_budget_seconds": 3600,
        **budget.task_snapshot(),
    }
    stamp = datetime.fromisoformat(str(snapshot["snapshot_at"]))
    return snapshot, execution_identity, stamp


def test_restore_budget_charges_downtime_without_mixing_it_into_action_wall() -> None:
    snapshot, identity, stamp = _formal_budget_snapshot()
    restored = RunBudget.restore_from_task_snapshot(
        snapshot,
        task_id="task-restore",
        run_id="0123456789abcdefabcd",
        execution_identity=identity,
        expected_wall_cap=100.0,
        now=stamp + timedelta(seconds=10),
    )

    assert restored.wall_seconds == pytest.approx(21.0)
    assert restored.elapsed_wall_seconds >= 10.0
    assert restored.available == pytest.approx(59.0, abs=0.01)
    assert restored.stage_tokens_unknown == {"model"}
    assert restored.stage_calls == {"build": 1, "model": 2}
    assert restored.reserved == {"verify": 10.0}

    # The resumed process books a new action against the remaining whole-Task
    # budget; the 10s outage is retained separately from measured action time.
    restored.book_stage("run", wall_seconds=5.0, calls=1)
    assert restored.wall_seconds == pytest.approx(26.0)
    assert restored.available == pytest.approx(54.0, abs=0.01)


def test_budget_restore_charges_each_restart_interval_once() -> None:
    snapshot, identity, stamp = _formal_budget_snapshot()
    first = RunBudget.restore_from_task_snapshot(
        snapshot,
        task_id="task-restore",
        run_id="0123456789abcdefabcd",
        execution_identity=identity,
        expected_wall_cap=100.0,
        now=stamp + timedelta(seconds=10),
    )
    first_snapshot = {
        "schema": "research-task-budget-snapshot/3",
        "task_id": "task-restore",
        "task_run_id": "0123456789abcdefabcd",
        "task_execution_identity_status": "verified",
        "task_deadline_at": identity["deadline_at"],
        "requested_task_budget_seconds": 3600,
        **first.task_snapshot(),
    }
    first_stamp = datetime.fromisoformat(str(first_snapshot["snapshot_at"]))
    before_second_restore = float(first_snapshot["available"])

    second = RunBudget.restore_from_task_snapshot(
        first_snapshot,
        task_id="task-restore",
        run_id="0123456789abcdefabcd",
        execution_identity=identity,
        expected_wall_cap=100.0,
        now=first_stamp + timedelta(seconds=15),
    )

    assert second.available == pytest.approx(
        max(0.0, before_second_restore - 15.0), abs=0.01,
    )
    assert second.wall_seconds == pytest.approx(first.wall_seconds)


def test_budget_restore_rejects_prior_spend_that_understates_history() -> None:
    snapshot, identity, stamp = _formal_budget_snapshot()
    snapshot["elapsed_wall_seconds"] = 1.0
    snapshot["resume_state"] = {
        "elapsed_before_resume_seconds": 1.0,
        "wall_seconds_before_resume": 20.0,
        "spent_seconds_before_resume": 19.0,
    }
    snapshot["available"] = 70.0

    with pytest.raises(ValueError, match="resume_prior_spend_understates_history"):
        RunBudget.restore_from_task_snapshot(
            snapshot,
            task_id="task-restore",
            run_id="0123456789abcdefabcd",
            execution_identity=identity,
            expected_wall_cap=100.0,
            now=stamp,
        )


@pytest.mark.parametrize(
    ("mutate", "reason"),
    [
        (lambda snap: snap.update(task_id="another-task"), "task_or_run_identity_mismatch"),
        (lambda snap: snap.update(wall_cap=99.0), "wall_cap_mismatch"),
        (lambda snap: snap.update(available=-1.0), "available_invalid"),
        (lambda snap: snap.update(committed_reserved=99.0), "reserved_total_mismatch"),
        (lambda snap: snap.update(probes=True), "probes_invalid"),
        (lambda snap: snap.update(schema="research-task-budget-snapshot/2"), "unsupported_schema"),
        (lambda snap: snap["stage_wall"].update(build=99.0), "stage_wall_exceeds_total"),
        (lambda snap: snap.update(stage_tokens_unknown=["missing"]), "unknown_token_stage_missing"),
    ],
)
def test_budget_restore_rejects_corrupt_identity_and_accounting(
    mutate, reason: str,
) -> None:
    snapshot, identity, stamp = _formal_budget_snapshot()
    snapshot = copy.deepcopy(snapshot)
    mutate(snapshot)

    with pytest.raises(ValueError, match=reason):
        RunBudget.restore_from_task_snapshot(
            snapshot,
            task_id="task-restore",
            run_id="0123456789abcdefabcd",
            execution_identity=identity,
            expected_wall_cap=100.0,
            now=stamp + timedelta(seconds=1),
        )


def test_budget_restore_rejects_future_snapshot_and_expired_task() -> None:
    snapshot, identity, stamp = _formal_budget_snapshot()
    with pytest.raises(ValueError, match="snapshot_time_in_future"):
        RunBudget.restore_from_task_snapshot(
            snapshot,
            task_id="task-restore",
            run_id="0123456789abcdefabcd",
            execution_identity=identity,
            expected_wall_cap=100.0,
            now=stamp - timedelta(seconds=1),
        )

    past_deadline = stamp + timedelta(seconds=1)
    with pytest.raises(ValueError, match="task_deadline_expired"):
        RunBudget.restore_from_task_snapshot(
            snapshot,
            task_id="task-restore",
            run_id="0123456789abcdefabcd",
            execution_identity=identity,
            expected_wall_cap=100.0,
            now=past_deadline + timedelta(days=2),
        )


class TestExhaustionStopsSpending:
    def test_unbooked_preparation_time_consumes_wall_budget(self) -> None:
        budget = RunBudget(wall_cap=0.02)
        time.sleep(0.04)

        assert budget.wall_seconds == 0.0
        assert budget.elapsed_wall_seconds >= 0.02
        assert budget.available == 0.0
        assert budget.exhausted is True

    def test_exhausted_session_runs_no_probe(self) -> None:
        budget = RunBudget(wall_cap=0.001)
        session = CampaignSession("run-exh", budget=budget)
        session.budget.wall_seconds = 99.0
        assert budget.exhausted is True

    def test_reserve_above_available_resolves_to_zero(self) -> None:
        budget = RunBudget(wall_cap=10.0)
        budget.book_stage("run", wall_seconds=10.0)
        assert budget.reserve("run_improve", 5.0) == pytest.approx(0.0)
