"""P1 tests: BehaviorOracle fail-closed defaults, and fix-confirmation gates.

Proves:
* an exit_code oracle with NO declared allowed_codes cannot be built (it must
  NOT default to allowing process exit 0);
* a missing / un-runnable oracle suite leaves fix confirmation unknown;
* FIX_CANNOT_TELL is never promoted to fix_confirmed by replay composition.
"""
from __future__ import annotations

import pytest

from vulnagent.verification.behavior_oracle import (
    OracleStatus,
    build_oracle,
    evaluate_oracle_suite,
)
from vulnagent.verification.pseudo_fix import (
    FIX_CANNOT_TELL,
    evaluate_fix_legitimacy,
)


def test_exit_code_oracle_without_declared_codes_is_unknown_not_pass():
    # Pre-fix build_oracle defaulted to [0], so "fixed process exited 0"
    # auto-confirmed a functional fix.  Post-fix the builder refuses.
    with pytest.raises(ValueError):
        build_oracle({"oracle_type": "exit_code"})


def test_empty_oracle_suite_does_not_pass():
    # No declared oracles -> suite status unknown, never PASS.
    suite = evaluate_oracle_suite(
        [], observations=[], produced_files={})
    assert suite.status == OracleStatus.UNKNOWN


def test_legal_sample_oracle_still_reports_fail_when_code_outside_set():
    oracle = build_oracle({"oracle_type": "exit_code", "allowed_codes": [42]})
    from vulnagent.verification.behavior_oracle import RunObservation
    suite = evaluate_oracle_suite(
        [{"oracle_type": "exit_code", "allowed_codes": [42]}],
        observations=[RunObservation(
            label="legal-0", executed=True, timed_out=False,
            return_code=0, stdout="", stderr="")],
        produced_files={})
    assert suite.status == OracleStatus.FAIL


def test_cannot_tell_legitimacy_is_not_fix_validated():
    # No legal regression runs -> legitimacy cannot_tell; the composition must
    # NOT treat that as a validated fix.
    leg = evaluate_fix_legitimacy(
        pov_fixed_return_code=0,
        pov_fixed_terminal="normal_exit",
        legal_runs=None,
        fixed_source_text="",
    )
    assert leg.kind == FIX_CANNOT_TELL
    assert leg.fix_validated is False
