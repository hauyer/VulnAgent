"""Zero-false-positive gate — advisory only.

Three checks: (1) reproducible crash, (2) not harness self-crash,
(3) root cause matches hypothesis.

**This gate never decides anything.** All three inputs are supplied by the
caller (in practice: by the model), so ``passed`` only restates what was
asserted. It is kept as a checklist for the trace, and every result carries
``advisory_only=True``; the only code allowed to confirm a candidate is the
verification layer, working from executed evidence.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["GateResult", "FalsePositiveGate"]


@dataclass(frozen=True, slots=True)
class GateResult:
    passed: bool
    reason: str
    gates: dict[str, bool]
    advisory_only: bool = True


class FalsePositiveGate:
    """Three-gate false positive checklist (no defaults: nothing passes unstated)."""

    def evaluate(self, *, reproducible: bool, harness_self_crash: bool,
                 root_cause_matches: bool) -> GateResult:
        """Run all three checks on explicitly supplied (caller-asserted) values."""
        gates = {
            "reproducible_crash": reproducible,
            "not_harness_self_crash": not harness_self_crash,
            "root_cause_matches": root_cause_matches,
        }
        passed = all(gates.values())
        reason = "all gates passed" if passed else "failed: " + ", ".join(
            k for k, v in gates.items() if not v
        )
        return GateResult(passed=passed, reason=reason, gates=gates,
                          advisory_only=True)