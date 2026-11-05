"""Section 4-D: internal four-tuple verification record.

Before this module, ``ReplayVerifier`` conflated four orthogonal questions into
a single ``CONFIRMED``/``REJECTED``/``UNCERTAIN`` status plus a
``fix_confirmed`` boolean on metadata:

  1. Did the vulnerable build actually reproduce the fault on an independent
     second execution? (``fault_reproduced``)
  2. Does the observed fault (read/write class, top frame, call site) actually
     match the candidate's claimed root cause? (``root_cause_supported``)
  3. Does the fixed build, fed the *same* input, exit without the fault?
     (``fix_validated``)
  4. What does the course's own judge say -- and crucially, that course judge
     is never auto-set to "passed" by this system. (``course_judge_status``)

A crash that reproduces but whose fixed build *still* crashes, or for which no
fixed build was ever supplied, is **not** a confirmed fix.  The old code
returned ``CONFIRMED`` in exactly those cases, with ``fix_confirmed=False`` on
metadata -- a contradiction that let the report claim a vulnerability stood
while the metadata admitted the fix was never validated.

This record is an INTERNAL DTO.  It lives under ``verification/`` and is
deliberately *not* exported from ``vulnagent.contracts``: the frozen public
schemas (``VulnerabilityStatus`` enum, ``VerificationResult``) are unchanged.
The four-tuple is surfaced on ``VerificationResult.metadata["verification_record"]``
so reports and UI can read it without widening the public state machine.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable

__all__ = [
    "VerificationRecord",
    "VERDICT_REPRODUCED_AND_FIXED",
    "VERDICT_FAULT_REPRODUCED_FIX_UNVALIDATED",
    "VERDICT_NOT_REPRODUCED",
    "VERDICT_VERIFICATION_UNAVAILABLE",
    "VERDICT_ROOT_CAUSE_UNCONFIRMED",
    "VERDICT_ROOT_CAUSE_UNAVAILABLE",
    "is_confirmed_verdict",
]


def is_confirmed_verdict(result: Any) -> bool:
    """Return True only for a ``CONFIRMED`` :class:`VerificationResult`.

    Lives in the verification layer so non-verification modules can *read*
    the decision without naming the public status members themselves.
    """
    from vulnagent.contracts import VulnerabilityStatus

    return getattr(result, "status", None) == VulnerabilityStatus.CONFIRMED

#: Verdict labels produced by :meth:`VerificationRecord.verdict_label`.
#:
#: * ``reproduced_and_fixed``            -- fault reproduced, root cause
#:                                        matches, fixed build passes on the
#:                                        same input.  This is the ONLY label
#:                                        that may promote to ``CONFIRMED``.
#: * ``fault_reproduced_fix_unvalidated`` -- fault reproduced, but the fixed
#:                                        build was missing, failed to build,
#:                                        timed out, or still crashed.  This
#:                                        is NOT a confirmation: the record
#:                                        stays ``UNCERTAIN`` until a real
#:                                        fixed comparison passes.
#: * ``not_reproduced``                  -- the vulnerable build did not
#:                                        reproduce the fault on the
#:                                        independent second run.
#: * ``verification_unavailable``        -- no conclusive independent
#:                                        reproduction observation exists.
#: * ``root_cause_unconfirmed``          -- the observed fault does not match
#:                                        the candidate's claimed root cause
#:                                        (different read/write class, different
#:                                        top frame, different call site).
#: * ``root_cause_unavailable``          -- the fault reproduced, but the
#:                                        available replay did not establish
#:                                        whether it matches the claimed cause.
VERDICT_REPRODUCED_AND_FIXED = "reproduced_and_fixed"
VERDICT_FAULT_REPRODUCED_FIX_UNVALIDATED = "fault_reproduced_fix_unvalidated"
VERDICT_NOT_REPRODUCED = "not_reproduced"
VERDICT_VERIFICATION_UNAVAILABLE = "verification_unavailable"
VERDICT_ROOT_CAUSE_UNCONFIRMED = "root_cause_unconfirmed"
VERDICT_ROOT_CAUSE_UNAVAILABLE = "root_cause_unavailable"


def _normalize_evidence_ids(items: Iterable[str]) -> list[str]:
    return [str(x) for x in items if x]


@dataclass(frozen=True, slots=True)
class VerificationRecord:
    """Four-tuple internal record of one independent verification run.

    Instances are immutable and built by :meth:`from_replay_result` after an
    independent second execution.  They are *not* persisted through the frozen
    ``Evidence`` contract; instead they are serialised onto
    ``VerificationResult.metadata["verification_record"]`` for reports.
    """

    #: Which candidate this verification is about.
    candidate_id: str
    #: Discovery-side run that produced the candidate / replay job.
    discovery_run_id: str
    #: Independent verification run id (a fresh clean workdir tag).  Never
    #: reused from the discovery side.
    verification_run_id: str
    #: Did the vulnerable build reproduce the fault on a clean rebuild?
    fault_reproduced: bool | None = None
    #: Does the observed fault (read/write class, top frame, call site) match
    #: the candidate's claimed root cause?  Same-CWE-family is NOT enough.
    root_cause_supported: bool | None = None
    #: Did the fixed build, fed the SAME input, exit without the fault?
    #: ``None`` means no fixed comparison was performed at all (no
    #: ``fixed_sources`` was supplied); ``False`` means a fixed comparison
    #: WAS attempted but failed (build error / still crashes / abnormal
    #: exit / environment failure).  Only ``True`` validates the fix.
    fix_validated: bool | None = None
    #: Course judge status / source.  Deliberately defaults to
    #: ``"not_judged"`` and is NEVER auto-set to "passed" by this system.
    #: A course verdict belongs to the external course judge / human review.
    course_judge_status: str = "not_judged"
    #: Did the on-disk input hash match the discovery-side recorded hash?
    input_sha256_match: bool | None = None
    #: Did the on-disk vulnerable sources and sealed build provenance match
    #: discovery-side identity? True records provenance consistency; it does
    #: not claim byte-for-byte equality with a separately rebuilt binary.
    source_build_match: bool | None = None
    #: Fresh evidence ids produced by THIS independent verification run.  They
    #: are distinct from discovery-side evidence ids.
    verification_evidence_ids: list[str] = field(default_factory=list)
    #: Free-text notes (external logs path, failure classification, ...).
    notes: str = ""

    # -- factory ----------------------------------------------------------
    @classmethod
    def from_replay_result(
        cls,
        *,
        candidate_id: str,
        replay_result: Any,
        replay_job: Any,
        verification_run_id: str,
        verification_evidence_ids: list[str],
        input_sha256_match: bool | None = None,
        source_build_match: bool | None = None,
        notes: str = "",
    ) -> "VerificationRecord":
        """Build a record from the internal ``ReplayComparison`` plus the
        discovery-side ``ReplayJob`` (or its serialized cfg dict).

        ``replay_result`` may be ``None`` when the independent run could not
        execute at all (env / identity failure) -- in that case every
        observed boolean stays ``None`` and the caller is expected to surface
        an ``UNCERTAIN`` verdict rather than a confirmation.
        """
        discovery_run_id = ""
        if replay_job is not None:
            discovery_run_id = str(
                getattr(replay_job, "discovery_run_id", None)
                or (
                    replay_job.get("discovery_run_id")
                    if isinstance(replay_job, dict)
                    else None
                )
                or ""
            )

        fault_reproduced: bool | None = None
        root_cause_supported: bool | None = None
        fix_validated: bool | None = None
        if replay_result is not None:
            second = bool(getattr(replay_result, "second_execution", False))
            replayed = bool(getattr(replay_result, "replayed_crash", False))
            fault_reproduced = second and replayed
            root_cause_supported = bool(
                getattr(replay_result, "root_cause_matches", False)
            )
            fix_confirmed = getattr(replay_result, "fix_confirmed", None)
            fixed_compared = bool(getattr(replay_result, "fixed_compared", False))
            # fix_validated is True ONLY when a fixed comparison was actually
            # performed AND it passed.  Build failure / still-crashes /
            # abnormal exit / timeout all collapse to False (we tried and it
            # failed), while NO fixed_sources at all stays None (we never
            # tried) -- the two are different evidence states and both are
            # unvalidated.
            if fixed_compared and fix_confirmed is True:
                fix_validated = True
            elif fixed_compared:
                fix_validated = False
            else:
                fix_validated = None  # no fixed comparison was ever attempted
        return cls(
            candidate_id=candidate_id,
            discovery_run_id=discovery_run_id,
            verification_run_id=verification_run_id,
            fault_reproduced=fault_reproduced,
            root_cause_supported=root_cause_supported,
            fix_validated=fix_validated,
            course_judge_status="not_judged",  # NEVER auto-set to "passed".
            input_sha256_match=input_sha256_match,
            source_build_match=source_build_match,
            verification_evidence_ids=_normalize_evidence_ids(verification_evidence_ids),
            notes=notes,
        )

    # -- verdict label ----------------------------------------------------
    def verdict_label(self) -> str:
        """Map the four-tuple to a coarse verdict label.

        Precedence:
          1. no conclusive reproduction    -> ``verification_unavailable``
          2. completed replay did not reproduce -> ``not_reproduced``
          3. root cause does not match      -> ``root_cause_unconfirmed``
          4. root cause observation missing  -> ``root_cause_unavailable``
          5. fault reproduced AND fix
             validated                       -> ``reproduced_and_fixed``
          6. fault reproduced but fix not
             validated (missing/failed/
             still-crashes)                  -> ``fault_reproduced_fix_unvalidated``
        """
        if self.fault_reproduced is None:
            return VERDICT_VERIFICATION_UNAVAILABLE
        if self.fault_reproduced is False:
            return VERDICT_NOT_REPRODUCED
        if self.root_cause_supported is False:
            return VERDICT_ROOT_CAUSE_UNCONFIRMED
        if self.root_cause_supported is None:
            return VERDICT_ROOT_CAUSE_UNAVAILABLE
        if self.fault_reproduced is True and self.fix_validated is True:
            return VERDICT_REPRODUCED_AND_FIXED
        return VERDICT_FAULT_REPRODUCED_FIX_UNVALIDATED

    # -- serialization ----------------------------------------------------
    def to_metadata_dict(self) -> dict[str, Any]:
        """Serialise onto ``VerificationResult.metadata["verification_record"]``.

        The public ``VerificationResult`` contract is unchanged; this dict is
        a free-form metadata blob that reports / UI can read.
        """
        return {
            "candidate_id": self.candidate_id,
            "discovery_run_id": self.discovery_run_id,
            "verification_run_id": self.verification_run_id,
            "fault_reproduced": self.fault_reproduced,
            "root_cause_supported": self.root_cause_supported,
            "fix_validated": self.fix_validated,
            "course_judge_status": self.course_judge_status,
            "input_sha256_match": self.input_sha256_match,
            "source_build_match": self.source_build_match,
            "verification_evidence_ids": list(self.verification_evidence_ids),
            "verdict_label": self.verdict_label(),
            "notes": self.notes,
        }
