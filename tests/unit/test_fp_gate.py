"""False positive gate tests."""

from __future__ import annotations

import pytest

from vulnagent.verification.fp_gate import FalsePositiveGate


class TestFalsePositiveGate:
    def test_all_gates_pass(self) -> None:
        gate = FalsePositiveGate()
        r = gate.evaluate(reproducible=True, harness_self_crash=False, root_cause_matches=True)
        assert r.passed is True

    def test_self_crash_rejected(self) -> None:
        gate = FalsePositiveGate()
        r = gate.evaluate(reproducible=True, harness_self_crash=True, root_cause_matches=True)
        assert r.passed is False
        assert "not_harness_self_crash" in r.reason

    def test_non_reproducible_rejected(self) -> None:
        gate = FalsePositiveGate()
        r = gate.evaluate(reproducible=False, harness_self_crash=False, root_cause_matches=True)
        assert r.passed is False

    def test_result_is_marked_advisory_only(self) -> None:
        """The gate only restates caller-asserted booleans; it must say so."""
        r = FalsePositiveGate().evaluate(
            reproducible=True, harness_self_crash=False, root_cause_matches=True)
        assert r.advisory_only is True

    def test_no_input_defaults_to_passing(self) -> None:
        """Every gate input is required: a caller cannot omit one into a pass."""
        with pytest.raises(TypeError):
            FalsePositiveGate().evaluate()  # type: ignore[call-arg]
