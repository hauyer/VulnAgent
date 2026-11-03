"""W6 / M3: crash feasibility review (Crash Validation Agent, passive side).

After the discovery side attributes a crash to the TARGET, the independent
verifier asks one more question that a bare sanitizer re-run cannot answer:

    *Did the fuzz input really reach the public entry and exercise target code*,
    or was the crash manufactured by the harness itself (NULL handle, a cast into
    an internal object API, an empty harness, or a non-fault abnormal exit /
    resource timeout that is not a vulnerability at all)?

This mirrors Google OSS-Fuzz-Gen's *Crash Validation Agent*, which filtered
57–65% of "program error" crashes as infeasible-from-entry.  The conclusion is
**structural only** and NEVER changes the frozen public status itself: it
returns a :class:`FeasibilityResult` that :class:`~vulnagent.verification.
replay_verifier.ReplayVerifier` consumes; the status application stays with
VerificationAgent.

The module is pure / I/O-free.  It reuses the shared
:mod:`vulnagent.verification.crash_signature` /
:func:`vulnagent.automation.harness_validity.attribute_crash` signals rather
than inventing a second sanitizer-text-only judge.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from vulnagent.verification.crash_signature import (
    SANITIZER_ASAN,
    SANITIZER_UBSAN,
    detect_sanitizer_fault,
)

__all__ = [
    "FeasibilityResult",
    "FEASIBILITY_FEASIBLE",
    "FEASIBILITY_HARNESS_INDUCED",
    "FEASIBILITY_PRECONDITION_UNKNOWN",
    "FEASIBILITY_NON_FAULT_EXIT",
    "FEASIBILITY_RESOURCE_OR_TIMEOUT",
    "classify_crash_feasibility",
]

#: Feasibility states.
FEASIBILITY_FEASIBLE = "feasible_from_public_entry"
FEASIBILITY_HARNESS_INDUCED = "harness_induced"
FEASIBILITY_PRECONDITION_UNKNOWN = "precondition_unknown"
FEASIBILITY_NON_FAULT_EXIT = "non_fault_abnormal_exit"
FEASIBILITY_RESOURCE_OR_TIMEOUT = "resource_or_timeout"


@dataclass(frozen=True, slots=True)
class FeasibilityResult:
    """Outcome of the crash-feasibility review.

    Attributes:
        feasibility: one of the ``FEASIBILITY_*`` constants.
        harness_valid: whether the harness was proven to build, satisfy object
            preconditions and route input to a public entry.
        target_effectively_tested: whether W4 coverage shows target code
            (not just the harness wrapper) was really executed.
        reasons: machine-readable findings.
        can_support_finding: True only when the crash is feasible from a
            public entry AND target code was effectively tested.  A
            harness-induced or resource/timeout outcome is never a finding.
    """

    feasibility: str
    harness_valid: bool
    target_effectively_tested: bool | None
    reasons: tuple[str, ...] = field(default_factory=tuple)

    @property
    def can_support_finding(self) -> bool:
        return (
            self.feasibility == FEASIBILITY_FEASIBLE
            and self.harness_valid
            and self.target_effectively_tested is not False
        )


def classify_crash_feasibility(
    *,
    stderr: str,
    return_code: int,
    timed_out: bool,
    harness_validity: dict | None,
    target_effectively_tested: bool | None,
) -> FeasibilityResult:
    """Classify whether an observed crash can be a real target finding.

    Args:
        stderr: the independent run's stderr.
        return_code: process exit code.
        timed_out: whether the run was killed for exceeding its budget.
        harness_validity: the W1 harness-validity snapshot, a dict mirroring
            :class:`~vulnagent.automation.harness_validity.HarnessValidity`
            (keys ``preconditions_ok``, ``input_reached_entry``,
            ``build_valid``, ``smoke``).  ``None`` means the evidence was not
            wired into this replay job (precondition_unknown -- we neither
            confirm nor dismiss).
        target_effectively_tested: W4 three-layer coverage signal; ``None``
            when coverage was not measured.
    """
    reasons: list[str] = []

    # 1) A timeout / resource kill is not a vulnerability finding.
    if timed_out:
        reasons.append("run exceeded its resource budget (timeout/resource kill)")
        return FeasibilityResult(
            feasibility=FEASIBILITY_RESOURCE_OR_TIMEOUT,
            harness_valid=False,
            target_effectively_tested=target_effectively_tested,
            reasons=tuple(reasons),
        )

    fault = detect_sanitizer_fault(stderr)

    # 2) Harness validity gate (reuse W1 evidence; never re-derive from text).
    harness_valid: bool | None
    if harness_validity is None:
        # Evidence not wired into this replay job: we CANNOT prove the harness
        # valid, but we also must NOT treat the crash as harness-induced.  This
        # is "precondition unknown" -- the normal root-cause / fix flow decides,
        # not an automatic rejection.
        harness_valid = None
        reasons.append(
            "harness_validity evidence not wired into this replay job"
        )
    else:
        pre = bool(harness_validity.get("preconditions_ok", True))
        reached = harness_validity.get("input_reached_entry")
        build_ok = bool(harness_validity.get("build_valid", True))
        smoke = str(harness_validity.get("smoke", "") or "")
        reach_state = str(
            harness_validity.get("input_reach_state") or "").strip().lower()
        # Stage D: structural defects are PROVEN harness misuse.  A smoke
        # crash-on-seed on an otherwise well-formed harness is NOT proven
        # misuse -- it may be a real target fault on benign input -- so it
        # stays "unknown" rather than being attributed to the harness.
        #
        # AUD-14 follow-up: "input reach was not statically proven" (the
        # harness forwards bytes through a helper the static pass cannot
        # follow) is missing information, NOT proof the input never arrives.
        # It stays ``None`` -- precondition unknown, which blocks confirmation
        # without auto-rejecting the crash as harness-induced.
        if not build_ok:
            reasons.append("harness did not build validly")
            harness_valid = False
        elif not pre:
            reasons.append(
                "harness violates object preconditions (NULL handle / "
                "internal-API cast)"
            )
            harness_valid = False
        elif reach_state == "not_reached_proven":
            reasons.append(
                "fuzz input never reaches a public entry (proven: the fuzzer "
                "body does not read the incoming bytes)"
            )
            harness_valid = False
        elif not (reach_state == "reached" or (reach_state == "" and reached is True)):
            reasons.append(
                "input reach not statically proven (helper indirection); "
                "not a proven harness defect"
            )
            harness_valid = None
        else:
            harness_valid = True
        if smoke == "harness_crash_on_seed":
            reasons.append(
                "well-formed harness crashed on the bootstrap seed; "
                "validity unknown (not proven harness misuse)"
            )
            harness_valid = None

    # 3) No sanitizer fault at all: a nonzero exit is a non-fault abnormal
    #    exit (assert / loader / unknown), not a reproduced vulnerability.
    if fault is None:
        if return_code == 0:
            reasons.append("process exited normally; no fault observed")
            return FeasibilityResult(
                feasibility=FEASIBILITY_NON_FAULT_EXIT,
                harness_valid=bool(harness_valid),
                target_effectively_tested=target_effectively_tested,
                reasons=tuple(reasons),
            )
        reasons.append(
            f"nonzero exit rc={return_code} with no recognized sanitizer "
            "fault (assert / loader / unknown signal)"
        )
        return FeasibilityResult(
            feasibility=FEASIBILITY_NON_FAULT_EXIT,
            harness_valid=bool(harness_valid),
            target_effectively_tested=target_effectively_tested,
            reasons=tuple(reasons),
        )

    # 4) There IS a sanitizer fault.  Was it induced by the harness?  Only a
    #    harness_validity snapshot that explicitly says invalid proves it.
    if harness_valid is False:
        reasons.append(
            "sanitizer fault observed and harness explicitly invalid; crash "
            "is attributed to the harness, not the target"
        )
        return FeasibilityResult(
            feasibility=FEASIBILITY_HARNESS_INDUCED,
            harness_valid=False,
            target_effectively_tested=target_effectively_tested,
            reasons=tuple(reasons),
        )

    # 5) Coverage must show target code really executed.
    if target_effectively_tested is False:
        reasons.append(
            "coverage shows only the harness wrapper executed, not target code"
        )
        return FeasibilityResult(
            feasibility=FEASIBILITY_PRECONDITION_UNKNOWN,
            harness_valid=bool(harness_valid),
            target_effectively_tested=False,
            reasons=tuple(reasons),
        )

    fault_name = (
        "ASan fault" if fault == SANITIZER_ASAN
        else "UBSan report" if fault == SANITIZER_UBSAN
        else "sanitizer fault"
    )
    if harness_valid is None:
        reasons.append(
            f"{fault_name}; harness validity not proven (no W1 evidence "
            "wired) -- precondition unknown"
        )
        return FeasibilityResult(
            feasibility=FEASIBILITY_PRECONDITION_UNKNOWN,
            harness_valid=None,
            target_effectively_tested=target_effectively_tested,
            reasons=tuple(reasons),
        )
    reasons.append(
        f"{fault_name}; harness valid and input reached a public entry; "
        "target code was effectively tested"
    )
    return FeasibilityResult(
        feasibility=FEASIBILITY_FEASIBLE,
        harness_valid=True,
        target_effectively_tested=target_effectively_tested,
        reasons=tuple(reasons),
    )
