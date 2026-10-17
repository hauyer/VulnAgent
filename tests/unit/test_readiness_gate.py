"""A6: internal readiness gate tests."""

from __future__ import annotations

from vulnagent.research.readiness_gate import assess_readiness


class TestReadinessGate:
    def test_all_true_passes(self) -> None:
        r = assess_readiness(
            has_entry_mapping=True, callsites_resolved=True, unknown_not_unreachable=True,
            hypothesis_state_distinction=True, no_mock_false_positives=True,
            harness_calls_target_api=True, experiment_spec_checkable=True,
            independent_verifier_reruns=True, tamper_fail_closed=True,
            runs_isolated=True, resume_identity_checked=True, audit_chain_complete=True,
        )
        assert r.passed is True

    def test_missing_one_fails(self) -> None:
        r = assess_readiness(
            has_entry_mapping=False, callsites_resolved=True, unknown_not_unreachable=True,
            hypothesis_state_distinction=True, no_mock_false_positives=True,
            harness_calls_target_api=True, experiment_spec_checkable=True,
            independent_verifier_reruns=True, tamper_fail_closed=True,
            runs_isolated=True, resume_identity_checked=True, audit_chain_complete=True,
        )
        assert r.passed is False
        assert len(r.checks) == 6
