"""AUD-18 D2: the preparation hard bound is fail-closed, never a soft timeout.

The full end-to-end overrun needs a real 600 s preparation, so the decision is
pinned at its boundary here; the caller's ``return finish(failed=True)`` is
what turns ``budget_exhausted`` into a failed task instead of a tiny campaign.
"""

from vulnagent.automation.discovery import (
    _PREPARATION_WALL_CAP_SECONDS,
    _preparation_overrun,
    _preparation_stage,
)


def test_preparation_stage_is_prepared_within_the_bound() -> None:
    stage = _preparation_stage(_PREPARATION_WALL_CAP_SECONDS)

    assert _preparation_overrun(_PREPARATION_WALL_CAP_SECONDS) is False
    assert stage["status"] == "prepared"
    assert stage["wall_cap_seconds"] == _PREPARATION_WALL_CAP_SECONDS
    assert stage["charged_to_fuzz_cap"] is False


def test_preparation_stage_closes_when_the_bound_is_exceeded() -> None:
    overrun = _PREPARATION_WALL_CAP_SECONDS + 0.5

    assert _preparation_overrun(overrun) is True
    stage = _preparation_stage(overrun)

    assert stage["status"] == "budget_exhausted"
    assert stage["elapsed_seconds"] == round(overrun, 3)
    assert stage["charged_to_fuzz_cap"] is False


def test_preparation_stage_keeps_the_measured_cost() -> None:
    stage = _preparation_stage(404.98)

    assert stage["status"] == "prepared"
    assert stage["elapsed_seconds"] == 404.98
