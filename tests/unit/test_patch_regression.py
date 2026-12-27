"""Tests for ``vulnagent.verification.patch_regression``.

Pins the three-condition post-patch gate:
  * PoV no longer triggers AND no new crash AND coverage not collapsed ->
    fix_validated=True, verdict reproduced_and_fixed;
  * PoV still triggers -> fix_validated=False, verdict rolls back to
    fault_reproduced_fix_unvalidated.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from vulnagent.verification.patch_regression import (
    DEFAULT_COVERAGE_DROP_TOLERANCE,
    PatchRegressionGate,
)
from vulnagent.verification.verification_record import (
    VERDICT_FAULT_REPRODUCED_FIX_UNVALIDATED,
    VERDICT_REPRODUCED_AND_FIXED,
)


def test_all_three_conditions_pass_validates_fix() -> None:
    gate = PatchRegressionGate()
    result = gate.evaluate(
        candidate_id="v-1",
        pov_triggers_on_fixed=False,
        new_crashes_on_fixed=False,
        ft_baseline=1000,
        ft_fixed=950,  # 5% drop < 10% tolerance
        oracle_functional_ok=True, semantic_passed=True,
        leak_status="clean", execution_evidence_ok=True,
    )
    assert result.pov_no_longer_triggers is True
    assert result.no_new_crash is True
    assert result.coverage_not_collapsed is True
    assert result.fix_validated is True
    assert result.verdict_label == VERDICT_REPRODUCED_AND_FIXED


def test_pov_still_triggers_invalidates_fix() -> None:
    gate = PatchRegressionGate()
    result = gate.evaluate(
        candidate_id="v-1",
        pov_triggers_on_fixed=True,  # PoV still crashes the fix
        new_crashes_on_fixed=False,
        ft_baseline=1000,
        ft_fixed=1000,
    )
    assert result.fix_validated is False
    assert result.verdict_label == VERDICT_FAULT_REPRODUCED_FIX_UNVALIDATED


def test_new_crash_invalidates_fix() -> None:
    gate = PatchRegressionGate()
    result = gate.evaluate(
        candidate_id="v-1",
        pov_triggers_on_fixed=False,
        new_crashes_on_fixed=True,
        ft_baseline=1000,
        ft_fixed=1000,
    )
    assert result.fix_validated is False
    assert result.verdict_label == VERDICT_FAULT_REPRODUCED_FIX_UNVALIDATED


def test_coverage_collapse_over_tolerance_invalidates_fix() -> None:
    gate = PatchRegressionGate(coverage_drop_tolerance=0.10)
    # ft dropped from 1000 to 850 = 15% drop > 10%.
    result = gate.evaluate(
        candidate_id="v-1",
        pov_triggers_on_fixed=False,
        new_crashes_on_fixed=False,
        ft_baseline=1000,
        ft_fixed=850,
    )
    assert result.coverage_not_collapsed is False
    assert result.fix_validated is False
    assert result.verdict_label == VERDICT_FAULT_REPRODUCED_FIX_UNVALIDATED


def test_unknown_coverage_is_fail_closed() -> None:
    gate = PatchRegressionGate()
    result = gate.evaluate(
        candidate_id="v-1",
        pov_triggers_on_fixed=False,
        new_crashes_on_fixed=False,
        ft_baseline=None,
        ft_fixed=None,
    )
    # Missing ft measurement cannot validate coverage -> fail closed.
    assert result.coverage_not_collapsed is None
    assert result.fix_validated is False
    assert result.verdict_label == VERDICT_FAULT_REPRODUCED_FIX_UNVALIDATED


def test_evaluate_from_replay_adapts_duck_typed_result() -> None:
    gate = PatchRegressionGate()
    fake_replay = SimpleNamespace(
        pov_replayed_crash=False,
        new_crashes=False,
        ft=980,
        oracle_functional_ok=True, semantic_passed=True,
        leak_status="clean", execution_evidence_ok=True,
    )
    result = gate.evaluate_from_replay(
        candidate_id="v-9",
        fixed_replay_result=fake_replay,
        ft_baseline=1000,
    )
    assert result.fix_validated is True
    assert result.ft_fixed == 980


def test_tolerance_bounds_are_validated() -> None:
    with pytest.raises(ValueError):
        PatchRegressionGate(coverage_drop_tolerance=1.5)
