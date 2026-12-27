"""Evidence independence evaluation (V0.5 Provenance + Phase 3D/3.5 Origin Audit).

Re-exports the single canonical implementation from
``vulnagent.utils.evidence_reliability_audit`` so ``verification/``,
``agents/reviewer_agent.py``, and ``report/generator.py`` share identical
origin-integrity rules (zero drift, zero architectural boundary violations).
"""

from vulnagent.utils.evidence_reliability_audit import (
    EvidenceIndependenceEvaluator,
    IndependenceAudit,
    ORIGIN_STATUS_CYCLE,
    ORIGIN_STATUS_INVALID_DIGEST,
    ORIGIN_STATUS_MISSING_PARENT,
    ORIGIN_STATUS_SHARED,
    ORIGIN_STATUS_SYNTHETIC,
    ORIGIN_STATUS_UNKNOWN,
    ORIGIN_STATUS_VERIFIED,
    PROVENANCE_KEY,
    declared_group_of,
    independence_group_of,
    is_valid_sha256,
    provenance_of,
)

__all__ = [
    "EvidenceIndependenceEvaluator",
    "IndependenceAudit",
    "ORIGIN_STATUS_CYCLE",
    "ORIGIN_STATUS_INVALID_DIGEST",
    "ORIGIN_STATUS_MISSING_PARENT",
    "ORIGIN_STATUS_SHARED",
    "ORIGIN_STATUS_SYNTHETIC",
    "ORIGIN_STATUS_UNKNOWN",
    "ORIGIN_STATUS_VERIFIED",
    "PROVENANCE_KEY",
    "declared_group_of",
    "independence_group_of",
    "is_valid_sha256",
    "provenance_of",
]
