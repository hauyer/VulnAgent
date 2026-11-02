"""W6 / R7: severity assessment driven by attacker-control evidence.

A CWE is a weakness *classification*, not a severity grade.  An out-of-bounds
read or a null-dereference does NOT automatically equal "high" or "RCE", and a
confident model utterance must never fill in an unknown severity.  This module
records the attacker-control surface and derives a severity ONLY from evidence:

* **UNKNOWN / pending** -- the default.  We know little more than "it crashed".
* **low / medium / high / critical** -- assigned only when the impact and
  reachability evidence below supports them.  There is deliberately no rule that
  maps a CWE straight onto HIGH.

R7 adds a *structured* assessment: the grade is derived from five evidence
dimensions that mirror the program facts of the research loop (R5):

1. **legal entry layer** -- ``declared`` (public API exists) /
   ``static_reachable`` (a call path reaches it) / ``dynamic_hit`` (a real run
   reached the entry and observed a fault) / ``none`` (no proven entry).  A
   crash with no proven legal entry is never high.
2. **input control** -- whether the bytes reaching the fault are attacker
   controlled (fuzzed file format = controlled; fixed internal constant = not).
3. **operation primitive** -- ``read`` / ``write`` / ``exec`` / unknown.  The
   CWE family may *hint* the primitive, but the grade still requires a runtime
   or independent corroboration layer.
4. **actual impact** -- ``crash_only`` / ``information_leak`` /
   ``arbitrary_code_execution`` / unknown.
5. **reachability / scenario** -- network / local / unauthorized / unknown, plus
   preconditions.

Severity stays on the internal record (and the candidate metadata); it never
changes the frozen public vulnerability status.
"""

from __future__ import annotations

from dataclasses import dataclass, field

__all__ = [
    "AttackerControl",
    "assess_severity",
    "assess_severity_structured",
    "access_class_from_cwe",
    "SeverityFacts",
    "SeverityAssessment",
    "SEVERITY_UNKNOWN",
    "ENTRY_NONE",
    "ENTRY_DECLARED",
    "ENTRY_STATIC_REACHABLE",
    "ENTRY_DYNAMIC_HIT",
]

SEVERITY_UNKNOWN = "unknown"

#: Impact classes we can actually evidence.
_IMPACT_CRASH = "crash_only"
_IMPACT_INFO_LEAK = "information_leak"
_IMPACT_CODE_EXEC = "arbitrary_code_execution"

#: Legal-entry layers (R5 program-fact identity).
ENTRY_NONE = "none"
ENTRY_DECLARED = "declared"
ENTRY_STATIC_REACHABLE = "static_reachable"
ENTRY_DYNAMIC_HIT = "dynamic_hit"
_ENTRY_LAYERS = (ENTRY_NONE, ENTRY_DECLARED, ENTRY_STATIC_REACHABLE, ENTRY_DYNAMIC_HIT)

#: Operation primitives (what the faulty code does to attacker-influenced memory).
_ACCESS_READ = "read"
_ACCESS_WRITE = "write"
_ACCESS_EXEC = "exec"

#: CWE -> operation primitive hint.  This is ONLY the *class of operation*; it
#: never by itself raises severity.  A CWE-787 with no observed fault stays
#: unknown.
_CWE_ACCESS_HINT: dict[str, str] = {
    "CWE-125": _ACCESS_READ,
    "CWE-126": _ACCESS_READ,
    "CWE-127": _ACCESS_READ,
    "CWE-200": _ACCESS_READ,
    "CWE-122": _ACCESS_WRITE,
    "CWE-787": _ACCESS_WRITE,
    "CWE-788": _ACCESS_WRITE,
    "CWE-415": _ACCESS_WRITE,   # double free
    "CWE-416": _ACCESS_WRITE,   # use-after-free (write primitive on freed block)
    "CWE-123": _ACCESS_WRITE,   # write-what-where
    "CWE-787": _ACCESS_WRITE,
    "CWE-476": "",              # null deref: read/write unknown until observed
    "CWE-119": "",
    "CWE-690": "",
}


def access_class_from_cwe(cwe_id: str | None) -> str:
    """Best-effort operation *class* from a CWE family.

    This is a hint about the KIND of memory operation, NOT a severity grade.
    Returns ``""`` when the CWE carries no reliable primitive (e.g. null
    dereference) so the caller must observe the primitive at runtime.
    """
    cwe = (cwe_id or "").strip().upper()
    return _CWE_ACCESS_HINT.get(cwe, "")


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


@dataclass(frozen=True, slots=True)
class SeverityFacts:
    """The five evidence dimensions that drive an R7 structured grade.

    Every field is an observed fact; there is no CWE/title shortcut.
    """

    entry_layer: str = ENTRY_NONE
    input_controlled: bool = False
    access_class: str = ""          # "" / read / write / exec
    impact: str = "unknown"          # crash_only / information_leak / arbitrary_code_execution / unknown
    reachability: str = "unknown"    # network / local / unauthorized / unknown
    preconditions: tuple[str, ...] = field(default_factory=tuple)
    basis: tuple[str, ...] = field(default_factory=tuple)

    def as_dict(self) -> dict:
        return {
            "entry_layer": self.entry_layer,
            "input_controlled": self.input_controlled,
            "access_class": self.access_class,
            "impact": self.impact,
            "reachability": self.reachability,
            "preconditions": list(self.preconditions),
            "basis": list(self.basis),
        }


@dataclass(frozen=True, slots=True)
class SeverityAssessment:
    """A graded severity WITH its evidence rationale (never CWE/title-derived)."""

    grade: str
    rationale: tuple[str, ...]
    evidence_based: bool
    facts: SeverityFacts

    def as_dict(self) -> dict:
        return {
            "grade": self.grade,
            "rationale": list(self.rationale),
            "evidence_based": self.evidence_based,
            "facts": self.facts.as_dict(),
        }


def assess_severity_structured(
    facts: SeverityFacts,
    *,
    cwe_id: str | None = None,
) -> SeverityAssessment:
    """Derive a severity grade + rationale purely from observed evidence.

    Stage D hard rule: the returned grade is always passed through
    :func:`_enforce_evidence_sources` -- a non-unknown grade with no named
    evidence basis is downgraded.  CWE and ASan reports are descriptive only.
    """
    return _enforce_evidence_sources(
        _assess_severity_structured(facts, cwe_id=cwe_id), facts
    )


def _assess_severity_structured(
    facts: SeverityFacts,
    *,
    cwe_id: str | None = None,
) -> SeverityAssessment:
    """Derive a severity grade + rationale purely from observed evidence.

    Grading rules (R7; no CWE/title shortcut):

    * No proven legal entry (``entry_layer == none``) -> ``unknown``, regardless
      of how alarming the CWE looks.
    * No impact beyond "it crashed" AND no established operation primitive ->
      ``unknown``.  A memory-safety CWE is not evidence of write/read impact.
    * Fault observed at runtime (``dynamic_hit``) with a **write** primitive and
      attacker-controlled input -> ``high``.
    * Fault observed with a **read** primitive -> ``medium`` (bounded disclosure).
    * Fault observed but operation primitive not established -> ``low``.
    * Only statically reachable (no dynamic observation) -> ``unknown``.
    * Information leak: ``medium`` over network, else ``low``.
    * Arbitrary code execution: ``critical`` over network, ``high`` for
      local/unauthorized, ``medium`` when reachability is unknown.
    * When input is NOT shown attacker-controlled the grade is capped at
      ``medium``.
    """
    rationale: list[str] = []
    entry = facts.entry_layer if facts.entry_layer in _ENTRY_LAYERS else ENTRY_NONE

    # 1) No proven legal entry -> cannot claim a high-impact reachable bug.
    if entry == ENTRY_NONE:
        rationale.append(
            "no proven legal entry (declared/static-reachable/dynamic-hit); "
            "crash alone does not establish reachability"
        )
        return SeverityAssessment(SEVERITY_UNKNOWN, tuple(rationale), False, facts)

    impact = facts.impact
    access = facts.access_class

    # 2) Code execution primitives: highest tier, gated by reachability.
    if impact == _IMPACT_CODE_EXEC:
        if facts.reachability == "network":
            grade = "critical"
        elif facts.reachability in ("local", "unauthorized"):
            grade = "high"
        else:
            grade = "medium"
        rationale.append(
            "arbitrary-code-execution primitive evidenced; reachability="
            f"{facts.reachability}"
        )
        if not facts.input_controlled:
            rationale.append("input control not independently shown; capped below critical")
            grade = "medium" if grade == "critical" else grade
        return SeverityAssessment(grade, tuple(rationale), True, facts)

    # 3) Information leak: bounded by reachability.
    if impact == _IMPACT_INFO_LEAK:
        grade = "medium" if facts.reachability == "network" else "low"
        rationale.append("information-disclosure primitive evidenced")
        return SeverityAssessment(grade, tuple(rationale), True, facts)

    # 4) Crash-only tier: the write/read primitive decides.
    if impact == _IMPACT_CRASH:
        if entry != ENTRY_DYNAMIC_HIT:
            rationale.append(
                "fault only hypothesized statically (not dynamically observed); "
                "a reachable crash is not yet proven"
            )
            return SeverityAssessment(SEVERITY_UNKNOWN, tuple(rationale), False, facts)
        # Runtime observation reached the entry: grade by operation primitive.
        if access == _ACCESS_WRITE and facts.input_controlled:
            rationale.append(
                "observed crash on a controlled write primitive (heap/stack "
                "overflow write)"
            )
            return SeverityAssessment("high", tuple(rationale), True, facts)
        if access == _ACCESS_WRITE:
            rationale.append(
                "observed write crash but input control not independently shown"
            )
            return SeverityAssessment("medium", tuple(rationale), True, facts)
        if access == _ACCESS_READ:
            rationale.append(
                "observed out-of-bounds read; bounded information disclosure"
            )
            return SeverityAssessment("medium", tuple(rationale), True, facts)
        # Crash observed, operation primitive unknown (e.g. null deref).
        rationale.append(
            "observed crash but the read/write/exec primitive was not "
            "established; cannot grade beyond low"
        )
        return SeverityAssessment("low", tuple(rationale), True, facts)

    # 5) No impact evidenced at all.
    rationale.append(
        "no impact beyond an unverified fault signal; CWE/title did not raise "
        "the grade"
    )
    return SeverityAssessment(SEVERITY_UNKNOWN, tuple(rationale), False, facts)


def _enforce_evidence_sources(
    assessment: SeverityAssessment, facts: SeverityFacts
) -> SeverityAssessment:
    """Stage D invariant: every non-unknown grade MUST be evidence-based.

    The grading rules above derive a grade only from observed evidence
    dimensions (entry layer, input control, primitive, impact, reachability)
    and record that basis in ``rationale``; CWE/ASan text is descriptive only.
    This fail-closed guard pins that invariant: a graded result whose
    ``evidence_based`` flag is not set -- i.e. the rule that produced it lacked
    an evidence basis -- is downgraded to ``unknown`` rather than trusted.
    """
    if assessment.grade == SEVERITY_UNKNOWN:
        return assessment
    if assessment.evidence_based:
        return assessment
    return SeverityAssessment(
        SEVERITY_UNKNOWN,
        tuple(assessment.rationale) + (
            "stage-D fail-closed: graded severity without an evidence basis; "
            "downgraded to unknown",
        ),
        False,
        facts,
    )


def assess_severity(
    *,
    cwe_id: str | None,
    control: AttackerControl,
) -> str:
    """Derive a severity grade from evidence only.

    The CWE is recorded for context but never, by itself, raises the grade.
    Kept for W6 compatibility; new code should use
    :func:`assess_severity_structured` to also get the rationale.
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
