"""Two-stage candidate intake: suggest hypotheses, then independent strict review.

Frontier-research increment. The old discovery path let a single agent's
observation (or a single LLM reply) flow straight from "I saw a crash" into a
candidate that the report layer could read as a near-confirmed finding. This
module splits that hand-off into two deliberately decoupled stages:

1. :func:`suggest_hypotheses` -- a *suggestion* stage. From a Batch C
   :class:`~vulnagent.research.run_observation.RunObservation` it emits
   CANDIDATE-level hypotheses only. It is structurally incapable of emitting
   ``CONFIRMED``: every returned hypothesis is locked to
   :attr:`~vulnagent.contracts.vulnerability.VulnerabilityStatus.CANDIDATE`.

2. :func:`critical_review` -- a *fresh-context strict review* stage. It takes a
   candidate plus its evidence and returns a :class:`CriticalReview`. The
   reviewer MAY conclude the candidate is not a vulnerability
   (``REJECTED``), but it MAY NOT promote anything to ``CONFIRMED``:
   ``CONFIRMED`` remains the exclusive write of ``VerificationAgent`` / the
   independent replay verifier. A rejection is only allowed when the review
   can cite a concrete ``file:line``; without a citable location the review
   stays ``needs_verification`` rather than rejecting into the void.

This module never mutates a candidate's ``status``. It produces DTOs that the
caller (the discovery / orchestration layer) may then act on; the state write
itself stays with whoever owns the status transition.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from collections.abc import Iterable
from typing import Any

from vulnagent.contracts.vulnerability import (
    VulnerabilityCandidate,
    VulnerabilityStatus,
)
from vulnagent.research.run_observation import RunObservation

__all__ = [
    "CandidateHypothesis",
    "CriticalReview",
    "suggest_hypotheses",
    "critical_review",
    "REVIEW_NEEDS_VERIFICATION",
    "REVIEW_REJECTED_NO_VULN",
]

#: :class:`CriticalReview.verdict` values.
REVIEW_NEEDS_VERIFICATION = "needs_verification"
REVIEW_REJECTED_NO_VULN = "rejected_no_vuln"


@dataclass(frozen=True, slots=True)
class CandidateHypothesis:
    """A CANDIDATE-level hypothesis produced by the suggestion stage.

    ``status`` is always
    :attr:`~vulnagent.contracts.vulnerability.VulnerabilityStatus.CANDIDATE`;
    the field is carried explicitly so a downstream consumer cannot mistake a
    suggestion for a confirmed finding.
    """

    hypothesis_id: str
    task_id: str
    vulnerability_type: str
    location_hint: str
    rationale: str
    confidence: float
    evidence_refs: tuple[str, ...] = ()
    status: str = VulnerabilityStatus.CANDIDATE.value


@dataclass(frozen=True, slots=True)
class CriticalReview:
    """Outcome of the fresh-context strict review of one candidate.

    ``verdict`` is one of ``REVIEW_*``. It is deliberately NEVER
    ``confirmed``: this stage can reject or send onward, but promotion to
    ``CONFIRMED`` is reserved for the independent replay verifier.

    ``cited_location`` is the ``file:line`` the reviewer anchored its verdict
    to. It is empty when the review could not cite a concrete location -- in
    which case a rejection is not permitted (see :func:`critical_review`).
    """

    candidate_id: str
    verdict: str
    cited_location: str
    reasoning: str
    reviewer: str = "critical_intake"
    evidence_refs: tuple[str, ...] = ()


def _location_hint_from_observation(obs: RunObservation) -> str:
    """Best-effort ``file:line`` hint carried through the observation."""
    for ref in obs.evidence_refs:
        if isinstance(ref, str) and ":" in ref:
            # evidence_refs may be "path.c:42#hash" or "path.c:42:8".
            head = ref.split("#", 1)[0]
            parts = head.rsplit(":", 1)
            if len(parts) == 2 and parts[1].isdigit():
                return head
    return ""


def suggest_hypotheses(
    observation: RunObservation,
    *,
    task_id: str,
    vulnerability_type: str = "unknown",
    rationale: str = "",
    confidence: float = 0.5,
) -> list[CandidateHypothesis]:
    """Suggest CANDIDATE-level hypotheses from one run observation.

    The suggestion is only emitted when the observation actually saw a target
    fault *at* the reached call site. A clean run, a harness-side crash, or a
    run that never reached the site produces no hypothesis -- absence of a
    signal is not laundered into a "probably vulnerable" suggestion.

    The returned hypotheses are always
    :attr:`~vulnagent.contracts.vulnerability.VulnerabilityStatus.CANDIDATE`;
    there is no parameter and no code path that can produce ``CONFIRMED``.
    """
    hypotheses: list[CandidateHypothesis] = []

    # Only a real target fault at a reached site justifies a hypothesis.
    if observation.target_fault is not True:
        return hypotheses
    if observation.callsite_reached is not True:
        # A crash we cannot tie to the watched call site is not a hypothesis
        # about *this* site.
        return hypotheses

    loc = _location_hint_from_observation(observation)
    stack_preview = " <- ".join(observation.observed_stack[:3])
    why = rationale or (
        f"target fault observed at reached call site; top frames: {stack_preview}"
        if stack_preview
        else "target fault observed at reached call site"
    )

    hid = f"hyp-{task_id}-{len(hypotheses)}"
    hypotheses.append(
        CandidateHypothesis(
            hypothesis_id=hid,
            task_id=task_id,
            vulnerability_type=vulnerability_type,
            location_hint=loc,
            rationale=why,
            confidence=float(confidence),
            evidence_refs=tuple(observation.evidence_refs),
            # status is intentionally fixed; no branch sets it to CONFIRMED.
        )
    )
    return hypotheses


def _candidate_cited_location(candidate: VulnerabilityCandidate) -> str:
    """Extract ``file:line`` from a candidate's frozen location, or ``""``."""
    loc = candidate.location
    if loc is None:
        return ""
    if not loc.file_path:
        return ""
    if loc.line_start is None:
        return ""
    return f"{loc.file_path}:{loc.line_start}"


def critical_review(
    candidate: VulnerabilityCandidate,
    evidence: Iterable[Any] | None = None,
    *,
    claim_no_vuln: bool = False,
    reviewer: str = "critical_intake",
    reasoning: str = "",
) -> CriticalReview:
    """Fresh-context strict review of one candidate.

    Parameters
    ----------
    candidate:
        The frozen :class:`~vulnagent.contracts.vulnerability.VulnerabilityCandidate`
        to review (read-only here).
    evidence:
        Evidence items backing the candidate; their ids are carried through.
    claim_no_vuln:
        The reviewer's judgment. When ``True`` *and* the candidate carries a
        citable ``file:line``, the review returns
        :data:`REVIEW_REJECTED_NO_VULN` (maps to ``REJECTED``). When
        ``True`` but no ``file:line`` can be cited, the rejection is refused
        and the review stays :data:`REVIEW_NEEDS_VERIFICATION` -- you cannot
        reject a hypothesis into the void.
    reviewer:
        Reviewer identity for the audit trail.
    reasoning:
        Free-text rationale.
    """
    cited = _candidate_cited_location(candidate)

    # Carry evidence ids through, best effort.
    ev_refs: list[str] = []
    for ev in evidence or ():
        eid = getattr(ev, "evidence_id", None) or getattr(ev, "id", None)
        if eid:
            ev_refs.append(str(eid))
    ev_refs.extend(candidate.evidence_ids or [])

    if claim_no_vuln:
        if cited:
            verdict = REVIEW_REJECTED_NO_VULN
            note = reasoning or f"reviewer concluded no vulnerability at {cited}"
        else:
            # Refuse to reject without a citable location.
            verdict = REVIEW_NEEDS_VERIFICATION
            note = (
                reasoning
                or "claim_no_vuln refused: candidate has no citable file:line; "
                "cannot reject without anchoring evidence"
            )
    else:
        verdict = REVIEW_NEEDS_VERIFICATION
        note = reasoning or "reviewer did not rule out the hypothesis; send to verification"

    # Hard invariant: this stage NEVER returns a confirmed verdict.
    assert verdict != VulnerabilityStatus.CONFIRMED.value, (
        "critical_review must never promote to CONFIRMED"
    )

    return CriticalReview(
        candidate_id=candidate.vulnerability_id,
        verdict=verdict,
        cited_location=cited,
        reasoning=note,
        reviewer=reviewer,
        evidence_refs=tuple(dict.fromkeys(ev_refs)),
    )
