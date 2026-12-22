"""AUD-18 D2 / LONGHAUL-ROBUST T4: preparation is a separately bounded phase.

The full end-to-end overrun needs a real preparation, so the decision is
pinned at its boundary here; the caller's ``return finish(failed=True)`` is
what turns ``budget_exhausted`` into a failed task instead of a tiny campaign.

T4 extended preparation to cover harness build, seed harvest and direction
triage, so its allowance must at least fit the measured 714.3 s worst case and
must stay aligned with the Task execution envelope's
``PREPARATION_ALLOWANCE_SECONDS``.
"""

from pathlib import Path

from vulnagent.automation import discovery
from vulnagent.automation.discovery import (
    _PREPARATION_WALL_CAP_SECONDS,
    _preparation_overrun,
    _preparation_stage,
)
from vulnagent.core.checkpoint import PREPARATION_ALLOWANCE_SECONDS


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


def test_allowance_covers_the_measured_build_and_triage_cost() -> None:
    """T4: admission/taint 332.4 s + build 309.9 s + triage 72.0 s fits."""
    measured = 332.4 + 309.9 + 72.0

    assert _PREPARATION_WALL_CAP_SECONDS == PREPARATION_ALLOWANCE_SECONDS
    assert _preparation_stage(measured)["status"] == "prepared"
    assert _preparation_stage(measured)["elapsed_seconds"] == 714.3


def test_fuzz_clock_starts_after_build_and_direction_triage() -> None:
    """T4: the single ``begin_campaign()`` sits after the final preparation
    record, so build/triage cost never eats the fuzz ``wall_cap``."""
    discovery_path = Path(discovery.__file__)
    parts_dir = discovery_path.with_name("_discovery_parts")
    # Check the logical source (facade + ordered parts) after the split.
    source = "\n".join(
        [
            discovery_path.read_text(encoding="utf-8"),
            *(
                part.read_text(encoding="utf-8")
                for part in sorted(parts_dir.glob("part_*.pyfrag"))
            ),
        ]
    )
    lines = source.splitlines()

    calls = [
        number for number, line in enumerate(lines, start=1)
        if line.strip() == "task_budget.begin_campaign()"
    ]
    assert len(calls) == 1, "Discovery must start the campaign clock exactly once"

    final_record = next(
        number for number, line in enumerate(lines, start=1)
        if 'record("preparation_final"' in line
    )
    longhaul_stage = next(
        number for number, line in enumerate(lines, start=1)
        if "# --- Stage B2" in line
    )
    assert final_record < calls[0] < longhaul_stage
