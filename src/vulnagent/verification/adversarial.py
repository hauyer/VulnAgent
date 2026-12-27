"""W6 / M10: adversarial (prosecutor / defense / judge) review.

TitanCA's *VulTrial* mock-court structure -- a Security Researcher presses
the finding, a Code Author argues normal-usage / alternative-cause, and a
Moderator / Review Board weighs the evidence -- maps directly onto this
project's boundary (AGENTS.md §7): the discovery side never confirms its own
finding; the independent verifier runs BOTH sides and a judge.

This module is deterministic and I/O-free.  An optional ``BaseLLM`` may be
supplied later to *suggest* defense hypotheses, but every conclusion the judge
reaches is overridable (and normally overridden) by structured evidence: the
LLM is never allowed to upgrade or downgrade the frozen status.  The status
itself is still applied ONLY by VerificationAgent.

Judge verdict labels (structural, not public status):

* ``supported``     -- prosecution's root-cause account is corroborated and no
                       defense alternative explains the observed fault.
* ``contradicted``  -- a defense alternative (harness misuse / UB noise / test
                       stub / third-party library) explains the fault better, or
                       the observed fault contradicts the claimed root cause.
* ``inconclusive`` -- evidence is insufficient either way -> UNCERTAIN.
"""

from __future__ import annotations

from dataclasses import dataclass, field

__all__ = [
    "AdversarialReview",
    "JUDGE_SUPPORTED",
    "JUDGE_CONTRADICTED",
    "JUDGE_INCONCLUSIVE",
    "run_adversarial_review",
]

JUDGE_SUPPORTED = "supported"
JUDGE_CONTRADICTED = "contradicted"
JUDGE_INCONCLUSIVE = "inconclusive"


@dataclass(frozen=True, slots=True)
class AdversarialReview:
    """Structured outcome of the mock-court review for one candidate.

    Attributes:
        prosecution: reasons the observed fault supports the claimed root cause.
        defense: plausible alternative explanations (harness misuse / UB noise /
            test stub / third-party library) and whether each is ruled out.
        judge_verdict: one of ``JUDGE_*``.
        judge_basis: short evidence-grounded reason for the verdict.
    """

    prosecution: tuple[str, ...]
    defense: tuple[str, ...]
    judge_verdict: str
    judge_basis: str

    def as_dict(self) -> dict:
        return {
            "prosecution": list(self.prosecution),
            "defense": list(self.defense),
            "judge_verdict": self.judge_verdict,
            "judge_basis": self.judge_basis,
        }


def run_adversarial_review(
    *,
    root_cause_supported: bool | None,
    root_cause_contradiction: str | None,
    harness_valid: bool,
    target_effectively_tested: bool | None,
    observed_access: str | None,
    expected_access: str | None,
    observed_top_frame_fn: str | None,
    expected_location: str | None,
    third_party_top_frame: bool = False,
) -> AdversarialReview:
    """Weigh prosecution vs. defense from structured evidence.

    Args:
        root_cause_supported: the W4-D root-cause corroboration flag
            (``None`` when not cross-checked).
        root_cause_contradiction: active contradiction string when the observed
            fault contradicts the claimed root cause.
        harness_valid: whether the harness was proven valid (W1).
        target_effectively_tested: W4 coverage signal.
        observed_access / expected_access: read/write class signals.
        observed_top_frame_fn / expected_location: callsite signals.
        third_party_top_frame: True when the #0 frame is inside a vendored /
            third-party library rather than the target's own code under audit.
    """
    prosecution: list[str] = []
    defense: list[str] = []

    # -- prosecution side -------------------------------------------------
    if root_cause_supported:
        prosecution.append(
            "observed signature CWE is compatible with the claimed root cause"
        )
    if observed_access and observed_access == expected_access:
        prosecution.append(
            f"read/write class corroborated ({observed_access})"
        )
    if observed_top_frame_fn and expected_location and (
        observed_top_frame_fn in expected_location
        or (expected_location or "")
        .split(":")[-1]
        .startswith(observed_top_frame_fn or "")
    ):
        prosecution.append("callsite/top frame corroborated")
    if harness_valid:
        prosecution.append("harness is valid; input reached a public entry")

    # -- defense side (normal-usage / alternative-cause) -------------------
    if harness_valid is False:
        defense.append(
            "harness may have induced the fault (NULL handle / internal-API "
            "cast / input never reached a public entry)"
        )
    elif harness_valid is None:
        defense.append(
            "harness validity not proven (W1 evidence not wired); cannot "
            "confirm input reached a public entry"
        )
    if target_effectively_tested is False:
        defense.append(
            "coverage shows only the harness wrapper ran, not target code"
        )
    if root_cause_contradiction:
        defense.append(f"observed fault contradicts claimed root cause: {root_cause_contradiction}")
    if observed_access and expected_access and observed_access != expected_access:
        defense.append(
            f"observed access '{observed_access}' != expected '{expected_access}'"
        )
    if third_party_top_frame:
        defense.append(
            "#0 frame is inside a third-party/vendored library, not the "
            "audited target code"
        )
    if root_cause_supported is None:
        defense.append(
            "no signature/candidate CWE was available to cross-check"
        )

    # -- judge -------------------------------------------------------------
    if root_cause_contradiction is not None or harness_valid is False:
        return AdversarialReview(
            prosecution=tuple(prosecution),
            defense=tuple(defense),
            judge_verdict=JUDGE_CONTRADICTED,
            judge_basis=(
                "defense alternative explains or outweighs the prosecution; "
                "fault cannot be credited to the claimed target root cause"
            ),
        )
    if root_cause_supported is True and harness_valid is True and not defense:
        return AdversarialReview(
            prosecution=tuple(prosecution),
            defense=(),
            judge_verdict=JUDGE_SUPPORTED,
            judge_basis=(
                "prosecution corroborated and no defense alternative remains"
            ),
        )
    # root_cause_supported True but harness unknown / some defense doubt
    # remains -> inconclusive (never auto-supported on unknown harness).
    return AdversarialReview(
        prosecution=tuple(prosecution),
        defense=tuple(defense),
        judge_verdict=JUDGE_INCONCLUSIVE,
        judge_basis=(
            "evidence insufficient to confirm or refute the claimed root cause "
            "(harness validity / provenance not fully established)"
        ),
    )
