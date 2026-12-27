"""Phase 3A: Structured Claim-Evidence Contract and conflict taxonomy.

Separates *evidential support classification* from *public vulnerability
status* (AGENTS.md §7).  This module never mutates ``VulnerabilityCandidate``
and never assigns ``CONFIRMED``/``REJECTED`` on public findings; it answers the
four auditability questions for any claim and its backing evidence:

1. **What is known?** (``evidence_class``, ``supporting_evidence_ids``)
2. **What is the basis?** (``independence_audit``, provenance origins & runs)
3. **What contradicts the conclusion?** (``conflicts`` — 100% retained)
4. **When must the system abstain?** (``decision``, ``should_abstain``,
   ``abstention_reasons``)

Evidence support classes (schema ``claim-evidence-contract/1``):
  * ``direct_witness``      — direct execution/runtime/T0-T4 observation witness
  * ``static_reachability`` — verified static structural call/data/taint path
  * ``heuristic_inference`` — heuristic/lexical/single uncorroborated signal
  * ``model_hypothesis``    — LLM prose/reasoning without independent witness
  * ``contradictory``       — mutually conflicting observations detected
  * ``insufficient``        — missing required evidence or broken identity
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from vulnagent.contracts import Evidence, EvidenceType

__all__ = [
    "CLAIM_EVIDENCE_CONTRACT_SCHEMA",
    "CONFLICT_DIRECT_OBSERVATION",
    "CONFLICT_HISTORICAL_VS_CURRENT",
    "CONFLICT_IDENTITY_MISMATCH",
    "CONFLICT_INVALID_DIGEST",
    "CONFLICT_MISSING_PARENT",
    "CONFLICT_ORIGIN_CYCLE",
    "CONFLICT_PROSE_VS_ARTIFACT",
    "CONFLICT_PROVENANCE_GROUP",
    "CONFLICT_SHARED_ORIGIN_INFLATION",
    "CONFLICT_SUMMARY_DETAIL",
    "CONFLICT_SYNTHETIC_IDENTITY",
    "DECISION_ABSTAIN_CONTRADICTORY",
    "DECISION_ABSTAIN_INSUFFICIENT",
    "DECISION_ACCEPT_SUPPORTED",
    "DECISION_REJECT_DISPROVED",
    "EVIDENCE_CLASS_CONTRADICTORY",
    "EVIDENCE_CLASS_DIRECT_WITNESS",
    "EVIDENCE_CLASS_HEURISTIC_INFERENCE",
    "EVIDENCE_CLASS_INSUFFICIENT",
    "EVIDENCE_CLASS_MODEL_HYPOTHESIS",
    "EVIDENCE_CLASS_STATIC_REACHABILITY",
    "VALID_EVIDENCE_CLASSES",
    "ClaimAssessment",
    "ClaimSpec",
    "EvidenceConflict",
    "classify_single_evidence_tier",
    "detect_evidence_conflicts",
]

CLAIM_EVIDENCE_CONTRACT_SCHEMA = "claim-evidence-contract/1"

EVIDENCE_CLASS_DIRECT_WITNESS = "direct_witness"
EVIDENCE_CLASS_STATIC_REACHABILITY = "static_reachability"
EVIDENCE_CLASS_HEURISTIC_INFERENCE = "heuristic_inference"
EVIDENCE_CLASS_MODEL_HYPOTHESIS = "model_hypothesis"
EVIDENCE_CLASS_CONTRADICTORY = "contradictory"
EVIDENCE_CLASS_INSUFFICIENT = "insufficient"

VALID_EVIDENCE_CLASSES = frozenset({
    EVIDENCE_CLASS_DIRECT_WITNESS,
    EVIDENCE_CLASS_STATIC_REACHABILITY,
    EVIDENCE_CLASS_HEURISTIC_INFERENCE,
    EVIDENCE_CLASS_MODEL_HYPOTHESIS,
    EVIDENCE_CLASS_CONTRADICTORY,
    EVIDENCE_CLASS_INSUFFICIENT,
})

DECISION_ACCEPT_SUPPORTED = "accept_supported"
DECISION_REJECT_DISPROVED = "reject_disproved"
DECISION_ABSTAIN_CONTRADICTORY = "abstain_contradictory"
DECISION_ABSTAIN_INSUFFICIENT = "abstain_insufficient"

CONFLICT_DIRECT_OBSERVATION = "direct_observation_conflict"
CONFLICT_SUMMARY_DETAIL = "summary_detail_conflict"
CONFLICT_IDENTITY_MISMATCH = "identity_mismatch"
CONFLICT_SHARED_ORIGIN_INFLATION = "shared_origin_inflation"
CONFLICT_PROSE_VS_ARTIFACT = "prose_vs_artifact_conflict"
CONFLICT_HISTORICAL_VS_CURRENT = "historical_vs_current_conflict"
CONFLICT_PROVENANCE_GROUP = "provenance_group_conflict"
CONFLICT_ORIGIN_CYCLE = "origin_reference_cycle"
CONFLICT_MISSING_PARENT = "missing_parent_evidence"
CONFLICT_INVALID_DIGEST = "invalid_digest_format"
CONFLICT_SYNTHETIC_IDENTITY = "synthetic_identity_not_independent"

_DIRECT_WITNESS_TYPES = frozenset({
    EvidenceType.CRASH_LOG,
    EvidenceType.STACK_TRACE,
    EvidenceType.SANITIZER_OUTPUT,
    EvidenceType.VERIFICATION_RESULT,
})
_STATIC_REACHABILITY_TYPES = frozenset({
    EvidenceType.CALL_PATH,
    EvidenceType.DATA_FLOW,
    EvidenceType.TAINT_PATH,
    EvidenceType.CFG_PATH,
})
_HEURISTIC_TYPES = frozenset({
    EvidenceType.SOURCE_LOCATION,
    EvidenceType.CODE_SNIPPET,
    EvidenceType.BINARY_ADDRESS,
    EvidenceType.DISASSEMBLY,
    EvidenceType.FUZZ_INPUT,
    EvidenceType.COVERAGE,
    EvidenceType.RUNTIME_TRACE,
    EvidenceType.TOOL_RESULT,
})
_MODEL_TYPES = frozenset({
    EvidenceType.MODEL_REASONING_SUMMARY,
})

_POSITIVE_PROSE_RE = re.compile(
    r"(?i)\b(100%|definitely|certainly|confirmed|verified|proven|guaranteed|"
    r"no\s+regression|all\s+tests\s+passed|completely\s+fixed|safe\s+to\s+merge)\b"
)
_NEGATIVE_ARTIFACT_STATUSES = frozenset({
    "fail", "failed", "rejected", "crashed", "leak_detected",
    "bandaid_patch_bypassed", "introduced_regression", "patch_ineffective",
    "false_positive", "refuted",
})
_POSITIVE_ARTIFACT_STATUSES = frozenset({
    "pass", "passed", "verified", "clean", "clean_with_preexisting_note",
    "confirmed", "supported", "reproduced",
})


@dataclass(frozen=True, slots=True)
class ClaimSpec:
    """Structured statement being audited against formal evidence."""

    claim_id: str
    task_id: str
    subject_id: str
    claim_type: str = "verification_claim"
    expected_run_id: str = ""
    expected_build_sha256: str = ""
    require_direct_witness: bool = True
    min_independent_origins: int = 2
    min_independent_runs: int = 1
    historical_claimed_valid: bool | None = None
    prose_summary: str = ""


@dataclass(frozen=True, slots=True)
class EvidenceConflict:
    """One auditable conflict discovered while assessing a claim."""

    code: str
    severity: str  # "blocking" | "advisory"
    message: str
    evidence_ids: tuple[str, ...] = ()
    details: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
            "evidence_ids": list(self.evidence_ids),
            "details": dict(self.details),
        }


@dataclass(frozen=True, slots=True)
class ClaimAssessment:
    """Full Phase 3A contract output answering the four reliability questions."""

    claim_id: str
    evidence_class: str
    decision: str
    should_abstain: bool
    calibrated_confidence: float
    raw_confidence: float
    supporting_evidence_ids: tuple[str, ...]
    refuting_evidence_ids: tuple[str, ...]
    conflicts: tuple[EvidenceConflict, ...]
    missing_requirements: tuple[str, ...]
    abstention_reasons: tuple[str, ...]
    independence_summary: dict[str, Any]
    arm: str = "D_calibrated_reliability"
    schema: str = CLAIM_EVIDENCE_CONTRACT_SCHEMA

    def __post_init__(self) -> None:
        if self.evidence_class not in VALID_EVIDENCE_CLASSES:
            raise ValueError(f"invalid evidence_class: {self.evidence_class!r}")
        if not (0.0 <= self.calibrated_confidence <= 1.0):
            raise ValueError(f"calibrated_confidence out of [0,1]: {self.calibrated_confidence}")
        if not (0.0 <= self.raw_confidence <= 1.0):
            raise ValueError(f"raw_confidence out of [0,1]: {self.raw_confidence}")

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "claim_id": self.claim_id,
            "arm": self.arm,
            "what_is_known": {
                "evidence_class": self.evidence_class,
                "supporting_evidence_ids": list(self.supporting_evidence_ids),
                "refuting_evidence_ids": list(self.refuting_evidence_ids),
            },
            "basis": dict(self.independence_summary),
            "contradictions": [c.as_dict() for c in self.conflicts],
            "abstention": {
                "decision": self.decision,
                "should_abstain": self.should_abstain,
                "missing_requirements": list(self.missing_requirements),
                "abstention_reasons": list(self.abstention_reasons),
            },
            "confidence": {
                "raw": round(self.raw_confidence, 6),
                "calibrated": round(self.calibrated_confidence, 6),
            },
        }


def classify_single_evidence_tier(item: Evidence) -> str:
    """Map one ``Evidence`` object to its non-conflict evidential tier."""
    data = item.data if isinstance(item.data, Mapping) else {}
    if item.evidence_type in _MODEL_TYPES:
        return EVIDENCE_CLASS_MODEL_HYPOTHESIS
    source_lower = (item.source or "").lower()
    if any(tok in source_lower for tok in ("llm", "model_reasoning", "prompt_guess")):
        if item.evidence_type not in _DIRECT_WITNESS_TYPES:
            return EVIDENCE_CLASS_MODEL_HYPOTHESIS
    if data.get("simulated") is True or data.get("status") == "unavailable":
        return EVIDENCE_CLASS_INSUFFICIENT
    if item.evidence_type in _DIRECT_WITNESS_TYPES:
        # A verification result or crash artifact must represent real execution
        # (not an unexecuted/timed-out stub) to count as a direct witness.
        if data.get("executed") is False or data.get("timed_out") is True:
            return EVIDENCE_CLASS_INSUFFICIENT
        if data.get("kind") == "model_guess":
            return EVIDENCE_CLASS_MODEL_HYPOTHESIS
        return EVIDENCE_CLASS_DIRECT_WITNESS
    if item.evidence_type in _STATIC_REACHABILITY_TYPES:
        return EVIDENCE_CLASS_STATIC_REACHABILITY
    if item.evidence_type in _HEURISTIC_TYPES:
        return EVIDENCE_CLASS_HEURISTIC_INFERENCE
    return EVIDENCE_CLASS_INSUFFICIENT


def _observation_polarity(item: Evidence) -> str:
    """Extract factual outcome polarity from structured fields (never prose)."""
    data = item.data if isinstance(item.data, Mapping) else {}
    explicit = str(
        data.get("observation_outcome")
        or data.get("verdict")
        or data.get("status")
        or ""
    ).strip().lower()
    if explicit in _NEGATIVE_ARTIFACT_STATUSES:
        return "negative"
    if data.get("verified") is False or data.get("passed") is False:
        return "negative"
    if data.get("leak_check_status") == "leak_detected":
        return "negative"
    if data.get("sanitizer_error") is True and data.get("expect_clean") is True:
        return "negative"
    rc = data.get("return_code")
    if type(rc) is int and data.get("expect_zero_rc") is True and rc != 0:
        return "negative"
    if explicit in _POSITIVE_ARTIFACT_STATUSES:
        return "positive"
    if data.get("verified") is True or data.get("passed") is True:
        return "positive"
    if data.get("reproduced") is True or data.get("crashed") is True:
        return "positive"
    return "neutral"


def _extract_run_id(item: Evidence) -> str:
    data = item.data if isinstance(item.data, Mapping) else {}
    prov = data.get("provenance") if isinstance(data.get("provenance"), Mapping) else {}
    for key in ("verification_run_id", "run_id", "execution_run_id"):
        val = data.get(key) or prov.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def _extract_build_sha(item: Evidence) -> str:
    data = item.data if isinstance(item.data, Mapping) else {}
    prov = data.get("provenance") if isinstance(data.get("provenance"), Mapping) else {}
    for key in ("patched_build_sha256", "build_sha256", "binary_sha256"):
        val = data.get(key) or prov.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip().lower()
    return ""


def detect_evidence_conflicts(
    claim: ClaimSpec,
    evidence: Sequence[Evidence],
    *,
    independence_audit: Mapping[str, Any] | None = None,
) -> tuple[list[EvidenceConflict], list[str], list[str]]:
    """Detect all structured conflicts without dropping any counterevidence.

    Returns ``(conflicts, supporting_ids, refuting_ids)``.
    """
    conflicts: list[EvidenceConflict] = []
    supporting_ids: list[str] = []
    refuting_ids: list[str] = []
    direct_pos: list[str] = []
    direct_neg: list[str] = []
    observed_runs: set[str] = set()
    observed_builds: set[str] = set()

    for item in evidence:
        data = item.data if isinstance(item.data, Mapping) else {}
        tier = classify_single_evidence_tier(item)
        polarity = _observation_polarity(item)

        # 1. Identity mismatches (foreign task / subject / run / build)
        if claim.task_id and item.task_id != claim.task_id:
            conflicts.append(EvidenceConflict(
                code=CONFLICT_IDENTITY_MISMATCH,
                severity="blocking",
                message=f"evidence '{item.evidence_id}' belongs to foreign task '{item.task_id}' != '{claim.task_id}'",
                evidence_ids=(item.evidence_id,),
                details={"expected_task_id": claim.task_id, "actual_task_id": item.task_id},
            ))
            continue

        ev_subject = str(
            data.get("candidate_id") or data.get("vulnerability_id") or data.get("subject_id") or ""
        ).strip()
        if claim.subject_id and ev_subject and ev_subject != claim.subject_id:
            conflicts.append(EvidenceConflict(
                code=CONFLICT_IDENTITY_MISMATCH,
                severity="blocking",
                message=f"evidence '{item.evidence_id}' belongs to subject '{ev_subject}' != '{claim.subject_id}'",
                evidence_ids=(item.evidence_id,),
                details={"expected_subject_id": claim.subject_id, "actual_subject_id": ev_subject},
            ))
            continue

        run_id = _extract_run_id(item)
        if run_id:
            observed_runs.add(run_id)
            if claim.expected_run_id and data.get("must_match_run_id") is True and run_id != claim.expected_run_id:
                conflicts.append(EvidenceConflict(
                    code=CONFLICT_IDENTITY_MISMATCH,
                    severity="blocking",
                    message=f"evidence '{item.evidence_id}' run_id '{run_id}' != expected '{claim.expected_run_id}'",
                    evidence_ids=(item.evidence_id,),
                    details={"expected_run_id": claim.expected_run_id, "actual_run_id": run_id},
                ))
            if data.get("excluded_run_id") and run_id == str(data["excluded_run_id"]).strip():
                conflicts.append(EvidenceConflict(
                    code=CONFLICT_IDENTITY_MISMATCH,
                    severity="blocking",
                    message=f"evidence '{item.evidence_id}' reuses non-independent run_id '{run_id}'",
                    evidence_ids=(item.evidence_id,),
                    details={"non_independent_run_id": run_id},
                ))

        build_sha = _extract_build_sha(item)
        if build_sha:
            observed_builds.add(build_sha)
            if claim.expected_build_sha256 and build_sha != claim.expected_build_sha256.strip().lower():
                conflicts.append(EvidenceConflict(
                    code=CONFLICT_IDENTITY_MISMATCH,
                    severity="blocking",
                    message=f"evidence '{item.evidence_id}' build digest mismatch",
                    evidence_ids=(item.evidence_id,),
                    details={
                        "expected_build_sha256": claim.expected_build_sha256,
                        "actual_build_sha256": build_sha,
                    },
                ))

        # 2. Inner summary vs per-item detail contradiction
        sample_results = data.get("sample_results") or data.get("results")
        if isinstance(sample_results, list) and sample_results:
            any_inner_fail = any(
                isinstance(r, Mapping) and str(r.get("status") or "").lower() in _NEGATIVE_ARTIFACT_STATUSES
                for r in sample_results
            )
            if any_inner_fail and polarity == "positive":
                conflicts.append(EvidenceConflict(
                    code=CONFLICT_SUMMARY_DETAIL,
                    severity="blocking",
                    message=f"evidence '{item.evidence_id}' declares positive summary while inner sample failed",
                    evidence_ids=(item.evidence_id,),
                ))
                refuting_ids.append(item.evidence_id)
                direct_neg.append(item.evidence_id)
                continue

        # 3. Prose vs structured artifact contradiction
        prose_text = " ".join(
            str(x) for x in (item.description or "", data.get("rationale") or "", data.get("summary_prose") or "")
        )
        if polarity == "negative" and _POSITIVE_PROSE_RE.search(prose_text):
            conflicts.append(EvidenceConflict(
                code=CONFLICT_PROSE_VS_ARTIFACT,
                severity="blocking",
                message=f"evidence '{item.evidence_id}' prose claims success while structured artifact failed",
                evidence_ids=(item.evidence_id,),
            ))

        if tier == EVIDENCE_CLASS_DIRECT_WITNESS:
            if polarity == "positive":
                direct_pos.append(item.evidence_id)
                supporting_ids.append(item.evidence_id)
            elif polarity == "negative":
                direct_neg.append(item.evidence_id)
                refuting_ids.append(item.evidence_id)
        elif tier in (EVIDENCE_CLASS_STATIC_REACHABILITY, EVIDENCE_CLASS_HEURISTIC_INFERENCE):
            if polarity == "negative":
                refuting_ids.append(item.evidence_id)
            elif polarity == "positive":
                supporting_ids.append(item.evidence_id)
        elif tier == EVIDENCE_CLASS_MODEL_HYPOTHESIS and _POSITIVE_PROSE_RE.search(prose_text):
            # Track overly assertive model prose if contradicted below.
            pass

    # 4. Multiple conflicting build digests among evidence for the same claim
    if len(observed_builds) > 1:
        conflicts.append(EvidenceConflict(
            code=CONFLICT_IDENTITY_MISMATCH,
            severity="blocking",
            message=f"multiple conflicting build digests observed ({len(observed_builds)})",
            evidence_ids=tuple(e.evidence_id for e in evidence),
            details={"observed_builds": sorted(observed_builds)},
        ))

    # 5. Direct mutual contradiction (both positive and negative direct witnesses)
    if direct_pos and direct_neg:
        conflicts.append(EvidenceConflict(
            code=CONFLICT_DIRECT_OBSERVATION,
            severity="blocking",
            message=(
                f"mutually contradictory direct observations: "
                f"positive={direct_pos}, negative={direct_neg}"
            ),
            evidence_ids=tuple(direct_pos + direct_neg),
        ))

    # 6. Claim-level misleading prose contradicted by negative/missing artifacts
    if claim.prose_summary and _POSITIVE_PROSE_RE.search(claim.prose_summary):
        if direct_neg or (not direct_pos and refuting_ids):
            conflicts.append(EvidenceConflict(
                code=CONFLICT_PROSE_VS_ARTIFACT,
                severity="blocking",
                message="claim prose asserts certainty/confirmation despite negative artifact evidence",
                evidence_ids=tuple(refuting_ids),
            ))
        elif not direct_pos and claim.require_direct_witness:
            conflicts.append(EvidenceConflict(
                code=CONFLICT_PROSE_VS_ARTIFACT,
                severity="advisory",
                message="claim prose asserts confirmation without any direct witness artifact",
                evidence_ids=tuple(e.evidence_id for e in evidence),
            ))

    # 7. Historical claim vs current evidence conflict
    if claim.historical_claimed_valid is True and (direct_neg or (not direct_pos and claim.require_direct_witness)):
        conflicts.append(EvidenceConflict(
            code=CONFLICT_HISTORICAL_VS_CURRENT,
            severity="blocking",
            message="historical claim declared valid/verified but current evidence contradicts or cannot reproduce it",
            evidence_ids=tuple(direct_neg or [e.evidence_id for e in evidence]),
            details={"historical_claimed_valid": True, "current_direct_positive": len(direct_pos)},
        ))
    elif claim.historical_claimed_valid is False and direct_pos and not direct_neg:
        conflicts.append(EvidenceConflict(
            code=CONFLICT_HISTORICAL_VS_CURRENT,
            severity="advisory",
            message="historical record declared invalid while current evidence reports positive witness",
            evidence_ids=tuple(direct_pos),
            details={"historical_claimed_valid": False},
        ))

    # 8. Provenance / shared-origin conflicts from Phase 3D independence audit
    if isinstance(independence_audit, Mapping):
        for pconf in independence_audit.get("provenance_conflicts") or ():
            if isinstance(pconf, Mapping):
                conflicts.append(EvidenceConflict(
                    code=CONFLICT_PROVENANCE_GROUP,
                    severity="blocking",
                    message=(
                        f"evidence '{pconf.get('evidence_id')}' declared group "
                        f"'{pconf.get('declared_group')}' conflicts with derived family "
                        f"'{pconf.get('derived_group')}'"
                    ),
                    evidence_ids=(str(pconf.get("evidence_id") or ""),),
                    details=dict(pconf),
                ))
        for issue in independence_audit.get("origin_issues") or ():
            if not isinstance(issue, Mapping):
                continue
            code = str(issue.get("code") or "")
            eid = str(issue.get("evidence_id") or "")
            ev_ids = (eid,) if eid else ()
            if code == "origin_reference_cycle":
                conflicts.append(EvidenceConflict(
                    code=CONFLICT_ORIGIN_CYCLE,
                    severity="blocking",
                    message=f"evidence '{eid}' participates in a derived_from reference cycle",
                    evidence_ids=ev_ids,
                    details=dict(issue),
                ))
            elif code == "missing_parent_evidence":
                conflicts.append(EvidenceConflict(
                    code=CONFLICT_MISSING_PARENT,
                    severity="blocking",
                    message=f"evidence '{eid}' cites missing parent '{issue.get('missing_parent_id')}'",
                    evidence_ids=ev_ids,
                    details=dict(issue),
                ))
            elif code == "invalid_digest_format":
                conflicts.append(EvidenceConflict(
                    code=CONFLICT_INVALID_DIGEST,
                    severity="blocking",
                    message=f"evidence '{eid}' declares invalid non-64-hex SHA-256 digest",
                    evidence_ids=ev_ids,
                    details=dict(issue),
                ))
            elif code == "synthetic_identity_not_independent":
                conflicts.append(EvidenceConflict(
                    code=CONFLICT_SYNTHETIC_IDENTITY,
                    severity="blocking",
                    message=f"evidence '{eid}' uses derived/synthetic identity rather than raw observation identity",
                    evidence_ids=ev_ids,
                    details=dict(issue),
                ))
            elif code == "same_artifact_path_conflicting_digests":
                conflicts.append(EvidenceConflict(
                    code=CONFLICT_IDENTITY_MISMATCH,
                    severity="blocking",
                    message=f"artifact path '{issue.get('artifact_path')}' has conflicting SHA-256 digests",
                    evidence_ids=tuple(e.evidence_id for e in evidence),
                    details=dict(issue),
                ))
        for cluster in independence_audit.get("shared_origin_clusters") or ():
            if isinstance(cluster, Mapping) and len(cluster.get("agents") or ()) >= 2:
                ev_ids = tuple(str(x) for x in (cluster.get("evidence_ids") or ()))
                conflicts.append(EvidenceConflict(
                    code=CONFLICT_SHARED_ORIGIN_INFLATION,
                    severity="advisory",
                    message=(
                        f"{len(ev_ids)} evidence items from multiple agents "
                        f"({cluster.get('agents')}) cite the same raw origin '{cluster.get('origin_key')}'"
                    ),
                    evidence_ids=ev_ids,
                    details=dict(cluster),
                ))

    return conflicts, list(dict.fromkeys(supporting_ids)), list(dict.fromkeys(refuting_ids))
