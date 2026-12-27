"""Stage F: new-target admission check (roadmap §6 F).

Before a new fuzz target enters the holdout track, it must pass an admission
gate: record why it is chosen, its license, confirm it has not touched the
answer, and note whether OSS-Fuzz already covers it. This keeps target
selection honest and auditable (no silent "let's fuzz this random lib").

This is a deterministic checklist gate; it does not download or run anything.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["TargetAdmission", "assess_target_admission"]

#: Licenses we accept for fuzzing research (open-source, redistribution ok).
ACCEPTABLE_LICENSES = frozenset(
    {"mit", "apache-2.0", "bsd", "isc", "lgpl", "gpl", "mpl-2.0", "zlib"}
)


@dataclass(frozen=True, slots=True)
class TargetAdmission:
    name: str
    license: str
    admitted: bool
    verdict: str  # admitted | rejected
    notes: tuple[str, ...] = ()


def assess_target_admission(
    name: str,
    *,
    license: str,
    rationale: str,
    no_answer_contact: bool,
    oss_fuzz_covered: bool,
) -> TargetAdmission:
    """Run the admission checklist for a new fuzz target.

    Args:
        name: target name.
        license: declared license (case-insensitive match).
        rationale: why this target is chosen.
        no_answer_contact: whether the target has been kept away from answers.
        oss_fuzz_covered: whether OSS-Fuzz already continuously covers it.

    Returns:
        A TargetAdmission with the verdict and any blocking notes.
    """
    notes: list[str] = []
    lic = license.strip().lower()
    if lic not in ACCEPTABLE_LICENSES:
        notes.append(f"license {license!r} not on the acceptable list")
    if not rationale.strip():
        notes.append("no selection rationale recorded")
    if not no_answer_contact:
        notes.append("target may have touched answers")

    admitted = len(notes) == 0
    return TargetAdmission(
        name=name,
        license=license,
        admitted=admitted,
        verdict="admitted" if admitted else "rejected",
        notes=tuple(notes),
    )
