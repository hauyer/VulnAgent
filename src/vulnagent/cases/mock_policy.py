"""Shared mock-profile / mock-finding predicates (AUD-10).

Kept in a standalone module rather than ``case_pack`` or ``case_ledger``:
``case_pack`` already imports ``case_ledger``, so putting the predicate in
either of them and importing it from the other would create a circular import.
Neither this module nor its callers reverse-import ``report``.

The single rule: a case is "mock" when the run that produced it used the
``mock`` execution profile, or when any projected finding carries an explicit
``metadata['mock'] == True``.  Mock output may be reported, but it must never
be packaged or counted as a formal case.
"""

from __future__ import annotations

from typing import Any, Iterable

#: The one execution profile whose output is never a real case.
MOCK_PROFILE = "mock"

__all__ = [
    "MOCK_PROFILE",
    "is_mock_profile",
    "finding_is_mock",
    "case_is_mock",
]


def is_mock_profile(profile: Any) -> bool:
    """True when ``profile`` normalises (case/whitespace) to ``"mock"``."""

    return str(profile or "").strip().casefold() == MOCK_PROFILE


def finding_is_mock(finding: Any) -> bool:
    """True when the finding carries an explicit ``metadata['mock'] == True``."""

    metadata = getattr(finding, "metadata", None)
    if not isinstance(metadata, dict):
        return False
    return metadata.get("mock") is True


def case_is_mock(profile: Any, findings: Iterable[Any] = ()) -> bool:
    """A case is mock when its source run was mock OR any finding is mock."""

    if is_mock_profile(profile):
        return True
    return any(finding_is_mock(finding) for finding in findings)
