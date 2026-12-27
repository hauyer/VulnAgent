"""AUD-18 D2: preparation is timed separately and never eats the fuzz cap.

``RunBudget.begin_campaign()`` splits the ledger into two clocks:

* preparation (index build + taint + build materials) is bounded by the caller
  (``PREPARATION_ALLOWANCE_SECONDS`` = 1200 s hard bound in Discovery, which now
  also covers harness build and direction triage) and is NOT charged to
  ``wall_cap``;
* the fuzz campaign starts from the full remaining cap afterwards.

A ledger that never calls ``begin_campaign`` keeps the historical accounting
byte-for-byte, so every pre-existing snapshot and caller is unaffected.
"""

from __future__ import annotations

import copy
import time
from datetime import datetime, timedelta, timezone

import pytest

from vulnagent.research.run_campaign import RunBudget

_TASK_ID = "task-restore"
_RUN_ID = "0123456789abcdefabcd"


def _identity(started: datetime, deadline: datetime) -> dict[str, object]:
    return {
        "schema": "task-execution/2",
        "task_id": _TASK_ID,
        "run_id": _RUN_ID,
        "budget_source": "task_time_budget",
        "requested_budget_seconds": 3600,
        "started_at": started.isoformat(),
        "deadline_at": deadline.isoformat(),
    }


def _snapshot(
    budget: RunBudget, deadline: datetime,
    *, drop_campaign: bool = False,
) -> dict[str, object]:
    snapshot: dict[str, object] = {
        "schema": "research-task-budget-snapshot/3",
        "task_id": _TASK_ID,
        "task_run_id": _RUN_ID,
        "task_execution_identity_status": "verified",
        "task_deadline_at": deadline.isoformat(),
        "requested_task_budget_seconds": 3600,
        **budget.task_snapshot(),
    }
    if drop_campaign:
        snapshot.pop("campaign", None)
    return snapshot


class TestPreparationClock:
    def test_preparation_bookings_do_not_consume_the_fuzz_cap(self) -> None:
        budget = RunBudget(wall_cap=100.0)
        budget.book_stage("build", wall_seconds=40.0, calls=1)
        assert budget.available == pytest.approx(60.0)
        assert budget.preparation_seconds == 0.0

        budget.begin_campaign()

        assert budget.preparation_seconds >= 0.0
        assert budget.available == pytest.approx(100.0, abs=0.05)
        # Nothing is lost from the ledger: the preparation is still reported.
        assert budget.wall_seconds == pytest.approx(40.0)
        assert budget.stage_wall["build"] == pytest.approx(40.0)

    def test_unbooked_preparation_elapsed_is_not_charged(self) -> None:
        budget = RunBudget(wall_cap=0.02)
        time.sleep(0.04)
        assert budget.available == 0.0

        budget.begin_campaign()

        assert budget.available == pytest.approx(0.02, abs=0.005)
        assert budget.preparation_seconds >= 0.04

    def test_begin_campaign_is_idempotent(self) -> None:
        budget = RunBudget(wall_cap=100.0)
        budget.book_stage("build", wall_seconds=20.0)
        budget.begin_campaign()
        offset = budget.preparation_seconds

        budget.book_stage("run", wall_seconds=10.0)
        budget.begin_campaign()

        assert budget.preparation_seconds == pytest.approx(offset)
        assert budget.available == pytest.approx(90.0, abs=0.05)

    def test_unstarted_ledger_charges_exactly_as_before(self) -> None:
        budget = RunBudget(wall_cap=10.0)
        budget.book_stage("build", wall_seconds=4.0)

        assert budget.available == pytest.approx(6.0)
        assert budget.preparation_seconds == 0.0
        assert budget.task_snapshot()["campaign"] == {
            "started": False,
            "elapsed_offset_seconds": 0.0,
            "wall_offset_seconds": 0.0,
        }


class TestCampaignSnapshotRoundTrip:
    def test_restore_keeps_preparation_outside_the_cap(self) -> None:
        started = datetime.now(timezone.utc) - timedelta(seconds=120)
        deadline = started + timedelta(seconds=3600)
        budget = RunBudget(wall_cap=100.0)
        budget.book_stage("build", wall_seconds=20.0, calls=1)
        budget.begin_campaign()
        budget.book_stage("run", wall_seconds=5.0, calls=1)
        snapshot = _snapshot(budget, deadline)
        stamp = datetime.fromisoformat(str(snapshot["snapshot_at"]))

        assert snapshot["campaign"]["started"] is True

        restored = RunBudget.restore_from_task_snapshot(
            snapshot,
            task_id=_TASK_ID,
            run_id=_RUN_ID,
            execution_identity=_identity(started, deadline),
            expected_wall_cap=100.0,
            now=stamp + timedelta(seconds=10),
        )

        # 20 s preparation + 5 s run were booked; only the 5 s run + 10 s
        # downtime are charged to the fuzz cap.
        assert restored.available == pytest.approx(85.0, abs=0.05)
        assert restored.preparation_seconds > 0.0
        restored.begin_campaign()  # no-op: a resumed campaign cannot re-open
        assert restored.available == pytest.approx(85.0, abs=0.5)

    def test_legacy_snapshot_without_campaign_block_restores_unchanged(self) -> None:
        started = datetime.now(timezone.utc) - timedelta(seconds=120)
        deadline = started + timedelta(seconds=3600)
        budget = RunBudget(wall_cap=100.0)
        budget.book_stage("build", wall_seconds=20.0, calls=1)
        budget.reserve("verify", 10.0)
        snapshot = _snapshot(budget, deadline, drop_campaign=True)
        stamp = datetime.fromisoformat(str(snapshot["snapshot_at"]))

        restored = RunBudget.restore_from_task_snapshot(
            snapshot,
            task_id=_TASK_ID,
            run_id=_RUN_ID,
            execution_identity=_identity(started, deadline),
            expected_wall_cap=100.0,
            now=stamp + timedelta(seconds=10),
        )

        # 100 - 20 booked - 10 reserved = 70 at snapshot; +10 s downtime = 60.
        assert restored.available == pytest.approx(60.0, abs=0.05)
        assert restored.preparation_seconds == 0.0

    @pytest.mark.parametrize(
        ("mutate", "reason"),
        [
            (
                lambda snap: snap.update(campaign={"started": False}),
                "campaign_state_invalid",
            ),
            (
                lambda snap: snap["campaign"].update(started="yes"),
                "campaign_started_invalid",
            ),
            (
                lambda snap: snap["campaign"].update(
                    started=False, elapsed_offset_seconds=5.0,
                ),
                "campaign_offsets_without_start",
            ),
            (
                lambda snap: snap["campaign"].update(
                    elapsed_offset_seconds=999.0,
                ),
                "campaign_offset_exceeds_snapshot",
            ),
        ],
    )
    def test_corrupt_campaign_block_is_rejected(self, mutate, reason: str) -> None:
        started = datetime.now(timezone.utc) - timedelta(seconds=120)
        deadline = started + timedelta(seconds=3600)
        budget = RunBudget(wall_cap=100.0)
        budget.book_stage("build", wall_seconds=20.0)
        budget.begin_campaign()
        snapshot = copy.deepcopy(_snapshot(budget, deadline))
        mutate(snapshot)
        stamp = datetime.fromisoformat(str(snapshot["snapshot_at"]))

        with pytest.raises(ValueError, match=reason):
            RunBudget.restore_from_task_snapshot(
                snapshot,
                task_id=_TASK_ID,
                run_id=_RUN_ID,
                execution_identity=_identity(started, deadline),
                expected_wall_cap=100.0,
                now=stamp + timedelta(seconds=1),
            )
