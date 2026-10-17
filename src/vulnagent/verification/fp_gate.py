"""Zero-false-positive gate.

Three-gate verification: (1) reproducible crash, (2) not harness self-crash,
(3) root cause matches hypothesis.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["GateResult", "FalsePositiveGate"]


@dataclass(frozen=True, slots=True)
class GateResult:
    passed: bool
    reason: str
    gates: dict[str, bool]


class FalsePositiveGate:
    """Three-gate false positive elimination."""

    def evaluate(self, reproducible: bool = True, harness_self_crash: bool = False,
                 root_cause_matches: bool = True) -> GateResult:
        """Run all three gates."""
        gates = {
            "reproducible_crash": reproducible,
            "not_harness_self_crash": not harness_self_crash,
            "root_cause_matches": root_cause_matches,
        }
        passed = all(gates.values())
        reason = "all gates passed" if passed else "failed: " + ", ".join(
            k for k, v in gates.items() if not v
        )
        return GateResult(passed=passed, reason=reason, gates=gates)
