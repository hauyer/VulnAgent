"""Artifact → Evidence mapping (section 5.4).

Tools produce EVIDENCE, never conclusions. This module maps adapter
artifact hints onto the frozen ``EvidenceType`` enum with the reliability
defaults from the plan table, and registers them through an injected
``EvidenceCollector``. Adapters themselves never write candidates.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..contracts.evidence import Evidence, EvidenceType
from ..utils.ids import new_evidence_id  # type: ignore[import-not-found]

# evidence_hint -> (EvidenceType, default reliability)
_EVIDENCE_RELIABILITY: dict[str, tuple[EvidenceType, float]] = {
    "taint_path": (EvidenceType.TAINT_PATH, 0.7),
    "data_flow": (EvidenceType.DATA_FLOW, 0.7),
    "disassembly": (EvidenceType.DISASSEMBLY, 0.6),
    "call_path": (EvidenceType.CALL_PATH, 0.6),
    "fuzz_input": (EvidenceType.FUZZ_INPUT, 0.9),
    "sanitizer_output": (EvidenceType.SANITIZER_OUTPUT, 0.95),
    "crash_log": (EvidenceType.CRASH_LOG, 0.95),
    "stack_trace": (EvidenceType.STACK_TRACE, 0.95),
    "coverage": (EvidenceType.COVERAGE, 0.9),
    "runtime_trace": (EvidenceType.RUNTIME_TRACE, 0.8),
    "verification_result": (EvidenceType.VERIFICATION_RESULT, 0.95),
    "tool_result": (EvidenceType.TOOL_RESULT, 0.6),
    "model_reasoning_summary": (EvidenceType.MODEL_REASONING_SUMMARY, 0.3),
}

HINTS: frozenset[str] = frozenset(_EVIDENCE_RELIABILITY)


def evidence_for_hint(
    *,
    task_id: str,
    producer: str,
    producer_version: str | None,
    hint: str,
    path: str,
    description: str,
    data: dict[str, Any] | None = None,
    reliability_override: float | None = None,
) -> Evidence:
    """Build one Evidence from an artifact hint (unknown hints → tool_result)."""
    evidence_type, default_reliability = _EVIDENCE_RELIABILITY.get(
        hint, (EvidenceType.TOOL_RESULT, 0.6)
    )
    return Evidence(
        evidence_id=new_evidence_id(),
        task_id=task_id,
        evidence_type=evidence_type,
        source=producer,
        description=description,
        artifact_path=Path(path).as_posix(),
        data=data or {},
        reliability=(
            reliability_override
            if reliability_override is not None
            else default_reliability
        ),
        created_by=producer,
    )


def register_artifacts(
    *,
    task_id: str,
    producer: str,
    producer_version: str | None,
    artifacts: list[dict[str, str]],
    collector: Any,
    evidence_ids: list[str] | None = None,
) -> list[str]:
    """Register all artifact entries with the collector; return evidence ids.

    An artifact dict carries ``path``, ``evidence_hint`` and optional
    ``description``/``data``. Registration is idempotent per path: the
    same collector call is safe to repeat.
    """
    registered: list[str] = evidence_ids or []
    for artifact in artifacts:
        hint = artifact.get("evidence_hint", "tool_result")
        if hint not in HINTS:
            hint = "tool_result"
        evidence = evidence_for_hint(
            task_id=task_id,
            producer=producer,
            producer_version=producer_version,
            hint=hint,
            path=artifact["path"],
            description=artifact.get("description", hint),
            data=artifact.get("data"),
        )
        collector.collect([evidence])
        registered.append(evidence.evidence_id)
    return registered
