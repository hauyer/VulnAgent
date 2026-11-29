"""R4: static-lead readiness gate at the Verification boundary.

A static lead (source audit / code audit / any candidate with no runtime-proof
evidence) may enter Verification, but it must carry:

* a concrete ``location_file`` and ``location_line``; and
* a reference to a completed execution record (or a declared input surface that
  the independent verifier can resolve).

Without both, this module produces an explicit ``UNCERTAIN`` verdict tagged
``missing_test_surface``.  It never writes ``CONFIRMED`` and it never asks an
LLM to fill the gap -- only an executable surface can promote a static lead.

The gate is deliberately a *pre-filter*: it does not open the run manifest.  A
declared surface only becomes a real one when ``EvidenceVerifier`` resolves the
completed-run record on disk, so a lenient gate can never manufacture a
``CONFIRMED``.

Contracts-only on purpose: the VerificationAgent must not import capability
packages, so the gate lives beside the agent and shares the frozen contracts.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from vulnagent.contracts import (
    Evidence,
    EvidenceType,
    VerificationResult,
    VulnerabilityCandidate,
    VulnerabilityStatus,
)

__all__ = [
    "MISSING_LOCATION_FILE",
    "MISSING_LOCATION_LINE",
    "MISSING_TEST_SURFACE",
    "RUNTIME_PROOF_TYPES",
    "STATIC_SOURCE_TYPES",
    "StaticLeadReadiness",
    "assess_static_lead",
    "blocked_verification_result",
]

#: Source types that describe static discovery rather than observed execution.
STATIC_SOURCE_TYPES = frozenset({"research", "source"})

#: Evidence that can only exist after the target actually ran.  Presence of any
#: of these means the candidate is not a static-only lead.
RUNTIME_PROOF_TYPES = frozenset({
    EvidenceType.CRASH_LOG,
    EvidenceType.SANITIZER_OUTPUT,
    EvidenceType.RUNTIME_TRACE,
})

MISSING_LOCATION_FILE = "location_file"
MISSING_LOCATION_LINE = "location_line"
MISSING_TEST_SURFACE = "missing_test_surface"

_SURFACE_KEYS = ("entry", "harness", "input", "poc_path", "image", "command")
#: Names of a completed execution record.  Accepted here as a pre-filter only;
#: the independent verifier confirms the run manifest on disk.  A pre-execution
#: hand-off token (``replay_job_id``) is not included.
_RUN_REFERENCE_KEYS = (
    "verification_run_id",
    "independent_run_id",
    "replay_run_id",
    "run_id",
)
_SENTINEL_VALUES = frozenset({"", "unknown", "unavailable", "none", "n/a", "false", "no"})


def _concrete(value: Any) -> bool:
    """Reject empty values and the honesty sentinels used elsewhere."""
    if isinstance(value, str):
        return value.strip().lower() not in _SENTINEL_VALUES
    if isinstance(value, (list, tuple, set, dict)):
        return bool(value)
    return bool(value)


@dataclass(frozen=True, slots=True)
class StaticLeadReadiness:
    """Whether a candidate may be handed to the independent verifier."""

    applicable: bool
    ready: bool
    missing: tuple[str, ...]
    surface: str | None
    location_file: str
    location_line: int | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "applicable": self.applicable,
            "ready": self.ready,
            "missing": list(self.missing),
            "surface": self.surface,
            "location_file": self.location_file,
            "location_line": self.location_line,
        }


def _has_runtime_proof(
    candidate: VulnerabilityCandidate,
    evidence_by_id: Mapping[str, Evidence],
) -> bool:
    for evidence_id in candidate.evidence_ids:
        item = evidence_by_id.get(evidence_id)
        if (
            item is not None
            and item.task_id == candidate.task_id
            and item.evidence_type in RUNTIME_PROOF_TYPES
        ):
            return True
    return False


def _location(candidate: VulnerabilityCandidate) -> tuple[str, int | None]:
    """Return the concrete file/line, falling back to metadata when present."""
    location = candidate.location
    file_path = (location.file_path if location is not None else None) or ""
    line_start = location.line_start if location is not None else None
    metadata = candidate.metadata or {}
    if not file_path:
        raw_file = metadata.get("location_file")
        if isinstance(raw_file, str):
            file_path = raw_file
    if line_start is None:
        raw_line = metadata.get("location_line")
        if isinstance(raw_line, int) and not isinstance(raw_line, bool):
            line_start = raw_line
    return file_path.strip(), line_start


def _test_surface(
    candidate: VulnerabilityCandidate,
    context_metadata: Mapping[str, Any] | None,
) -> str | None:
    """Return a short surface name when the lead can actually be exercised."""
    metadata = candidate.metadata or {}
    for source in (metadata, context_metadata or {}):
        if any(_concrete(source.get(key)) for key in _RUN_REFERENCE_KEYS):
            return "execution_record"
    if _replay_surface(metadata.get("replay_context")):
        return "replay_context"
    if context_metadata:
        if _replay_surface(context_metadata.get("replay_config")):
            return "replay_config"

    declared = metadata.get("test_surface")
    if isinstance(declared, str) and _concrete(declared):
        return "test_surface"
    if isinstance(declared, dict) and any(
        _concrete(declared.get(key)) for key in _SURFACE_KEYS
    ):
        return "test_surface"

    if _concrete(metadata.get("input_recipe")) and _concrete(
        metadata.get("harness_executes")
    ):
        return "input_recipe+harness"

    if _concrete(metadata.get("poc_path")) and (
        _concrete(metadata.get("image")) or _concrete(metadata.get("command"))
    ):
        return "sealed_image"
    replay = metadata.get("replay")
    if isinstance(replay, dict) and _replay_surface(replay):
        return "sealed_image"
    return None


def _replay_surface(config: Any) -> bool:
    if not isinstance(config, dict):
        return False
    has_input = _concrete(config.get("input_path")) or _concrete(
        config.get("poc_path")
    )
    has_target = any(
        _concrete(config.get(key))
        for key in ("vuln_sources", "image", "command", "target")
    )
    return has_input and has_target


def assess_static_lead(
    candidate: VulnerabilityCandidate,
    evidence_by_id: Mapping[str, Evidence],
    context_metadata: Mapping[str, Any] | None = None,
) -> StaticLeadReadiness:
    """Classify a candidate as ready/blocked for independent verification.

    ``applicable`` is false when the candidate already carries runtime-proof
    evidence; such a candidate keeps its existing path and is never blocked by
    this static-lead rule.
    """

    has_runtime = _has_runtime_proof(candidate, evidence_by_id)
    applicable = candidate.source_type in STATIC_SOURCE_TYPES or not has_runtime
    file_path, line_start = _location(candidate)
    surface = _test_surface(candidate, context_metadata)
    if not applicable:
        return StaticLeadReadiness(
            applicable=False,
            ready=True,
            missing=(),
            surface=surface,
            location_file=file_path,
            location_line=line_start,
        )

    missing: list[str] = []
    if not file_path:
        missing.append(MISSING_LOCATION_FILE)
    if line_start is None or line_start <= 0:
        missing.append(MISSING_LOCATION_LINE)
    if surface is None:
        missing.append(MISSING_TEST_SURFACE)
    return StaticLeadReadiness(
        applicable=True,
        ready=not missing,
        missing=tuple(missing),
        surface=surface,
        location_file=file_path,
        location_line=line_start,
    )


def blocked_verification_result(
    candidate: VulnerabilityCandidate,
    readiness: StaticLeadReadiness,
) -> VerificationResult:
    """Build the explicit ``UNCERTAIN`` verdict for a blocked static lead.

    ``missing_test_surface`` is always present (possibly empty) so a report can
    tell "no surface" apart from "location incomplete" without parsing prose.
    """

    missing_surface = [
        item for item in readiness.missing if item == MISSING_TEST_SURFACE
    ]
    return VerificationResult(
        vulnerability_id=candidate.vulnerability_id,
        task_id=candidate.task_id,
        status=VulnerabilityStatus.UNCERTAIN,
        confidence=min(max(candidate.confidence, 0.0), 0.35),
        rationale=(
            "Static lead held at UNVERIFIED: "
            f"missing {', '.join(readiness.missing)}. "
            "Independent verification requires a concrete file/line and a "
            "testable input surface; model review cannot substitute for it."
        ),
        evidence_ids=list(candidate.evidence_ids),
        metadata={
            "verification_outcome": "unverified",
            "static_lead_gate": "blocked",
            "missing_test_surface": missing_surface,
            "missing_static_lead_fields": list(readiness.missing),
            "static_lead_surface": readiness.surface,
            "static_lead_location": {
                "file": readiness.location_file,
                "line": readiness.location_line,
            },
        },
    )
