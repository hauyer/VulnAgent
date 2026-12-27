"""Stage A6: internal readiness gate (roadmap §7 A6).

Before running the full course benchmark, six internal thresholds must pass.
This module turns them into an executable checklist: each threshold is a bool
with a note, and the gate reports pass/fail. It does NOT itself run the targets;
it takes the observed evidence and decides whether the system is ready.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["ReadinessReport", "assess_readiness"]


@dataclass(frozen=True, slots=True)
class ReadinessReport:
    passed: bool
    checks: tuple[tuple[str, bool, str], ...]  # (name, ok, note)


def assess_readiness(
    *,
    has_entry_mapping: bool,
    callsites_resolved: bool,
    unknown_not_unreachable: bool,
    hypothesis_state_distinction: bool,
    no_mock_false_positives: bool,
    harness_calls_target_api: bool,
    experiment_spec_checkable: bool,
    independent_verifier_reruns: bool,
    tamper_fail_closed: bool,
    runs_isolated: bool,
    resume_identity_checked: bool,
    audit_chain_complete: bool,
) -> ReadinessReport:
    """Evaluate the six A6 thresholds from observed evidence."""
    checks = (
        ("entry_callsite_mapping",
         has_entry_mapping and callsites_resolved and unknown_not_unreachable,
         "targets show entry map + callsites; unknown not written as unreachable"),
        ("hypothesis_state_disambiguation",
         hypothesis_state_distinction and no_mock_false_positives,
         "confirmed/not_observed/environment/disproven distinguished; no Mock false positive"),
        ("harness_invokes_target_api",
         harness_calls_target_api and experiment_spec_checkable,
         "harness actually calls target API; spec conditions checkable"),
        ("independent_verification",
         independent_verifier_reruns and tamper_fail_closed,
         "verifier recomputes; tamper/delete/wrong-location fail closed"),
        ("run_isolation",
         runs_isolated and resume_identity_checked,
         "runs do not share artifacts; resume rejected on identity drift"),
        ("audit_chain",
         audit_chain_complete,
         "budget/container/logs/model/evidence fully auditable"),
    )
    passed = all(ok for _, ok, _ in checks)
    return ReadinessReport(passed=passed, checks=checks)
