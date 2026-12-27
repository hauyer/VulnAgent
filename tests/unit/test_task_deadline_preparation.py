"""AUD-18 D2 / LONGHAUL-ROBUST T4: preparation and campaign are separately bounded.

Discovery caps preparation at ``PREPARATION_ALLOWANCE_SECONDS`` (1200 s, which
also covers harness build and direction triage) and never charges it to the fuzz
``wall_cap``. The Task execution envelope must reserve the same allowance,
otherwise a slow preparation burns the campaign deadline before the runtime can
route to FuzzAgent (observed: 247.5 s preparation + harness > 330 s deadline).

Total Task bound stays finite and explicit:
``PREPARATION_ALLOWANCE_SECONDS + requested_budget_seconds``. The campaign's
precise bound remains ``RunBudget.wall_cap``; this only stops preparation from
being charged twice. Non-research Tasks keep the old deadline exactly.
"""

from __future__ import annotations

from datetime import datetime
from types import SimpleNamespace

from vulnagent.automation import discovery
from vulnagent.core.checkpoint import (
    PREPARATION_ALLOWANCE_SECONDS,
    create_task_execution_identity,
    validate_task_execution_identity,
)


def _task(metadata: dict[str, object]) -> SimpleNamespace:
    return SimpleNamespace(
        task_id="task-deadline-test",
        target=SimpleNamespace(metadata=metadata),
    )


def _delta(identity: dict[str, object]) -> float:
    started = datetime.fromisoformat(str(identity["started_at"]).replace("Z", "+00:00"))
    deadline = datetime.fromisoformat(str(identity["deadline_at"]).replace("Z", "+00:00"))
    return (deadline - started).total_seconds()


def test_preparation_allowance_keeps_campaign_routable() -> None:
    identity = create_task_execution_identity(
        _task({"analysis_mode": "research", "time_budget_seconds": 330}),
    )

    assert identity["preparation_budget_seconds"] == PREPARATION_ALLOWANCE_SECONDS
    assert _delta(identity) == 330 + PREPARATION_ALLOWANCE_SECONDS
    assert validate_task_execution_identity(
        identity, task_id="task-deadline-test",
    ) == []

    # The real run spent 247.51 s in preparation. At that instant the envelope
    # still leaves the FULL campaign budget, so the runtime can route to Fuzz.
    used = 247.51
    assert _delta(identity) - used >= 330
    assert discovery._PREPARATION_WALL_CAP_SECONDS == PREPARATION_ALLOWANCE_SECONDS


def test_oversized_preparation_allowance_fails_closed() -> None:
    identity = create_task_execution_identity(
        _task({"analysis_mode": "research", "time_budget_seconds": 330}),
    )

    too_long = dict(identity, preparation_budget_seconds=PREPARATION_ALLOWANCE_SECONDS + 1)
    assert validate_task_execution_identity(
        too_long, task_id="task-deadline-test",
    ) == ["task_execution_identity_fields_invalid"]

    # Even a numerically consistent envelope cannot exceed the hard allowance.
    widened = dict(identity)
    widened.pop("preparation_budget_seconds")
    assert validate_task_execution_identity(
        widened, task_id="task-deadline-test",
    ) == ["task_execution_identity_budget_mismatch"]


def test_non_research_task_deadline_unchanged() -> None:
    identity = create_task_execution_identity(
        _task({"time_budget_seconds": 330}),
    )

    assert identity["preparation_budget_seconds"] is None
    assert _delta(identity) == 330
    assert validate_task_execution_identity(
        identity, task_id="task-deadline-test",
    ) == []
