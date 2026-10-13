"""WP4: evidence gate for research-loop actions.

Every model action must cite at least one ProgramModel / Observation
Evidence before it may advance a hypothesis (dev doc 2026-10-13 section 9,
WP4).  Pattern-card refs alone never satisfy the gate: they are generic
heuristics, not evidence about THIS target.  The gate is a pure function —
it reads the hypothesis and the evidence list and returns what is missing.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from vulnagent.contracts import Evidence, EvidenceType
from vulnagent.contracts.research import HypothesisRecord

#: Evidence types that count as target-specific grounding for an action.
_PROGRAM_MODEL_TYPES = frozenset(
    {
        EvidenceType.CODE_SNIPPET,
        EvidenceType.SOURCE_LOCATION,
        EvidenceType.CALL_PATH,
        EvidenceType.DATA_FLOW,
        EvidenceType.CFG_PATH,
    }
)
_OBSERVATION_TYPES = frozenset(
    {
        EvidenceType.CRASH_LOG,
        EvidenceType.STACK_TRACE,
        EvidenceType.SANITIZER_OUTPUT,
        EvidenceType.RUNTIME_TRACE,
        EvidenceType.COVERAGE,
        EvidenceType.TOOL_RESULT,
        EvidenceType.VERIFICATION_RESULT,
    }
)
_MODEL_REASONING = frozenset({EvidenceType.MODEL_REASONING_SUMMARY})


@dataclass(frozen=True, slots=True)
class EvidenceGateResult:
    """Outcome of the evidence check for one hypothesis action."""

    ok: bool
    cited: tuple[str, ...] = ()
    missing: tuple[str, ...] = ()
    note: str = ""


def check_hypothesis_evidence(
    hypothesis: HypothesisRecord,
    evidence_items: list[Evidence],
) -> EvidenceGateResult:
    """Require at least one ProgramModel- or Observation-grade evidence.

    ``MODEL_REASONING_SUMMARY`` and pattern-card refs are explicitly
    insufficient (evidence-first principle, dev doc section 6.1).
    """
    owned_ids = set(hypothesis.evidence_ids or [])
    owned = [
        item for item in evidence_items if item.evidence_id in owned_ids
    ]
    if not owned:
        return EvidenceGateResult(
            ok=False,
            missing=(
                "at least one ProgramModel/Observation Evidence must be "
                "attached to the hypothesis before the next action"
            ),
            note="no cited evidence at all",
        )
    grounded: list[str] = []
    reasoning_only: list[str] = []
    for item in owned:
        if item.evidence_type in _PROGRAM_MODEL_TYPES | _OBSERVATION_TYPES:
            grounded.append(item.evidence_id)
        elif item.evidence_type in _MODEL_REASONING:
            reasoning_only.append(item.evidence_id)
    if grounded:
        return EvidenceGateResult(
            ok=True,
            cited=tuple(grounded),
            note=(
                "grounded by ProgramModel/Observation evidence"
                if not reasoning_only
                else "grounded (model-reasoning evidence also present, "
                "auxiliary only)"
            ),
        )
    return EvidenceGateResult(
        ok=False,
        cited=tuple(reasoning_only),
        missing=(
            "only model-reasoning evidence is attached; cite at least one "
            "ProgramModel/Observation Evidence for this target"
        ),
        note="reasoning-only evidence does not clear the gate",
    )


def gate_blocks_action(
    hypothesis: HypothesisRecord,
    evidence_items: list[Evidence],
) -> bool:
    """True when the hypothesis must not advance to the next action."""
    return not check_hypothesis_evidence(hypothesis, evidence_items).ok


__all__ = [
    "EvidenceGateResult",
    "check_hypothesis_evidence",
    "gate_blocks_action",
]
