"""W6: severity assessment driven by attacker-control evidence.

A CWE is a weakness *classification*, not a severity grade.  An out-of-bounds
read or a null-dereference does NOT automatically equal "high" or "RCE", and a
confident model utterance must never fill in an unknown severity.  This module
records the attacker-control surface and derives a severity ONLY from evidence:

* **UNKNOWN / pending** -- the default.  We know little more than "it crashed".
* **low / medium / high / critical** -- assigned only when the impact and
  reachability evidence below supports them.  There is deliberately no rule that
  maps a CWE straight onto HIGH.

Severity stays on the internal record (and the candidate metadata); it never
changes the frozen public vulnerability status.
"""

from __future__ import annotations

from dataclasses import dataclass, field

__all__ = [
    "AttackerControl",
    "assess_severity",
    "SEVERITY_UNKNOWN",
]

SEVERITY_UNKNOWN = "unknown"

#: Impact classes we can actually evidence.
_IMPACT_CRASH = "crash_only"
_IMPACT_INFO_LEAK = "information_leak"
_IMPACT_CODE_EXEC = "arbitrary_code_execution"


@dataclass(frozen=True, slots=True)
class AttackerControl:
    """Evidence about how much an attacker controls.

    Attributes:
        entry: the public entry / API through which input reaches the fault.
        reachability: ``"network"`` / ``"local"`` / ``"unauthorized"`` /
            ``"unknown"`` -- how the input reaches the entry.
        preconditions: human list of preconditions (parsing flags, version, ...).
        deployment: deployment scenario note.
        impact_evidence: one of the ``_IMPACT_*`` constants when evidenced,
            else ``"unknown"``.
        impact_evidence_basis: what backs ``impact_evidence`` (e.g. ASan
            heap-overflow write vs. a plain SEGV).
    """

    entry: str = ""
    reachability: str = "unknown"
    preconditions: tuple[str, ...] = field(default_factory=tuple)
    deployment: str = ""
    impact_evidence: str = "unknown"
    impact_evidence_basis: str = ""

    def as_dict(self) -> dict:
        return {
            "entry": self.entry,
            "reachability": self.reachability,
            "preconditions": list(self.preconditions),
            "deployment": self.deployment,
            "impact_evidence": self.impact_evidence,
            "impact_evidence_basis": self.impact_evidence_basis,
        }


def assess_severity(
    *,
    cwe_id: str | None,
    control: AttackerControl,
) -> str:
    """Derive a severity grade from evidence only.

    The CWE is recorded for context but never, by itself, raises the grade.
    """
    impact = control.impact_evidence

    # No evidence of impact beyond "it crashed" -> unknown.  Do NOT infer
    # high from a memory-safety CWE.
    if impact == _IMPACT_CRASH or impact == "unknown":
        return SEVERITY_UNKNOWN

    # Information leak: bounded.
    if impact == _IMPACT_INFO_LEAK:
        if control.reachability == "network":
            return "medium"
        return "low"

    # Arbitrary code execution: only when evidenced AND reachable.
    if impact == _IMPACT_CODE_EXEC:
        if control.reachability == "network":
            return "critical"
        if control.reachability in ("local", "unauthorized"):
            return "high"
        return "medium"

    return SEVERITY_UNKNOWN
