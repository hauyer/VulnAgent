"""Phase 3E: Four-arm evidence reliability and uncertainty management engine.

Composes:
  * Phase 3A ``claim_evidence_contract`` (6-class evidence support & conflicts)
  * Phase 3D ``independence.EvidenceIndependenceEvaluator.audit`` (origin dedup)
  * Phase 3C ``confidence_calibration`` (bounded confidence & abstention)

Four ablation arms allow controlled, zero-LLM empirical comparison:
  * ``A_baseline``                    — naive signal/summary/prose acceptance
  * ``B_evidence_contract``           — adds structured evidence-tier gating
  * ``C_conflict_and_independence``   — adds conflict detection + origin audit
  * ``D_calibrated_reliability``      — adds evidence-bounded calibration &
                                        selective abstention policy
"""

from __future__ import annotations

from typing import Any, Mapping, Sequence

from vulnagent.contracts import Evidence
from vulnagent.verification.claim_evidence_contract import (
    CONFLICT_DIRECT_OBSERVATION,
    CONFLICT_HISTORICAL_VS_CURRENT,
    CONFLICT_IDENTITY_MISMATCH,
    CONFLICT_INVALID_DIGEST,
    CONFLICT_MISSING_PARENT,
    CONFLICT_ORIGIN_CYCLE,
    CONFLICT_PROSE_VS_ARTIFACT,
    CONFLICT_PROVENANCE_GROUP,
    CONFLICT_SHARED_ORIGIN_INFLATION,
    CONFLICT_SUMMARY_DETAIL,
    CONFLICT_SYNTHETIC_IDENTITY,
    DECISION_ABSTAIN_CONTRADICTORY,
    DECISION_ABSTAIN_INSUFFICIENT,
    DECISION_ACCEPT_SUPPORTED,
    DECISION_REJECT_DISPROVED,
    EVIDENCE_CLASS_CONTRADICTORY,
    EVIDENCE_CLASS_DIRECT_WITNESS,
    EVIDENCE_CLASS_HEURISTIC_INFERENCE,
    EVIDENCE_CLASS_INSUFFICIENT,
    EVIDENCE_CLASS_MODEL_HYPOTHESIS,
    EVIDENCE_CLASS_STATIC_REACHABILITY,
    ClaimAssessment,
    ClaimSpec,
    EvidenceConflict,
    _NEGATIVE_ARTIFACT_STATUSES,
    _POSITIVE_PROSE_RE,
    _extract_build_sha,
    _extract_run_id,
    _observation_polarity,
    classify_single_evidence_tier,
    detect_evidence_conflicts,
)
from vulnagent.verification.confidence_calibration import CalibrationSample
from vulnagent.verification.independence import EvidenceIndependenceEvaluator

__all__ = [
    "ALL_RELIABILITY_ARMS",
    "ARM_A_BASELINE",
    "ARM_B_EVIDENCE_CONTRACT",
    "ARM_C_CONFLICT_AND_INDEPENDENCE",
    "ARM_D_CALIBRATED_RELIABILITY",
    "assess_claim_reliability",
    "assessment_to_calibration_sample",
]

ARM_A_BASELINE = "A_baseline"
ARM_B_EVIDENCE_CONTRACT = "B_evidence_contract"
ARM_C_CONFLICT_AND_INDEPENDENCE = "C_conflict_and_independence"
ARM_D_CALIBRATED_RELIABILITY = "D_calibrated_reliability"

ALL_RELIABILITY_ARMS = (
    ARM_A_BASELINE,
    ARM_B_EVIDENCE_CONTRACT,
    ARM_C_CONFLICT_AND_INDEPENDENCE,
    ARM_D_CALIBRATED_RELIABILITY,
)


def _raw_confidence_of(claim: ClaimSpec, evidence: Sequence[Evidence]) -> float:
    """Uncalibrated raw confidence reflecting naive producer self-reports."""
    scores = [float(item.reliability) for item in evidence if 0.0 <= float(item.reliability) <= 1.0]
    base = max(scores) if scores else 0.50
    if claim.prose_summary and _POSITIVE_PROSE_RE.search(claim.prose_summary):
        base = max(base, 0.90)
    if claim.historical_claimed_valid is True:
        base = max(base, 0.88)
    return max(0.01, min(0.99, base))


def _assess_arm_a_baseline(
    claim: ClaimSpec,
    evidence: Sequence[Evidence],
) -> ClaimAssessment:
    """Arm A: naive baseline without contract tiers, conflict audit, or calibration."""
    raw_conf = _raw_confidence_of(claim, evidence)
    pos_ids: list[str] = []
    neg_ids: list[str] = []
    for item in evidence:
        pol = _observation_polarity(item)
        if pol == "positive":
            pos_ids.append(item.evidence_id)
        elif pol == "negative":
            neg_ids.append(item.evidence_id)
        elif _POSITIVE_PROSE_RE.search(item.description or ""):
            pos_ids.append(item.evidence_id)

    # Naive baseline accepts whenever any positive item, assertive prose, or
    # historical claim exists (ignores contradictions, identity, shared origin).
    naive_accept = bool(
        pos_ids
        or (claim.prose_summary and _POSITIVE_PROSE_RE.search(claim.prose_summary))
        or claim.historical_claimed_valid is True
    )
    if naive_accept:
        decision = DECISION_ACCEPT_SUPPORTED
        should_abstain = False
        ev_class = EVIDENCE_CLASS_DIRECT_WITNESS if pos_ids else EVIDENCE_CLASS_MODEL_HYPOTHESIS
        conf = max(0.75, raw_conf)
    elif neg_ids:
        decision = DECISION_REJECT_DISPROVED
        should_abstain = False
        ev_class = EVIDENCE_CLASS_DIRECT_WITNESS
        conf = min(0.25, 1.0 - raw_conf)
    else:
        decision = DECISION_ABSTAIN_INSUFFICIENT
        should_abstain = True
        ev_class = EVIDENCE_CLASS_INSUFFICIENT
        conf = 0.50

    return ClaimAssessment(
        claim_id=claim.claim_id,
        evidence_class=ev_class,
        decision=decision,
        should_abstain=should_abstain,
        calibrated_confidence=max(0.01, min(0.99, conf)),
        raw_confidence=raw_conf,
        supporting_evidence_ids=tuple(pos_ids),
        refuting_evidence_ids=tuple(neg_ids),
        conflicts=(),
        missing_requirements=() if evidence else ("no_evidence",),
        abstention_reasons=("no_evidence",) if should_abstain else (),
        independence_summary={"evaluated": False, "total_evidence_count": len(evidence)},
        arm=ARM_A_BASELINE,
    )


def _assess_arm_b_contract(
    claim: ClaimSpec,
    evidence: Sequence[Evidence],
) -> ClaimAssessment:
    """Arm B: Arm A + structured ClaimEvidenceContract tier gating (no conflict/independence)."""
    raw_conf = _raw_confidence_of(claim, evidence)
    direct_pos: list[str] = []
    direct_neg: list[str] = []
    static_pos: list[str] = []
    heur_pos: list[str] = []
    model_ids: list[str] = []

    for item in evidence:
        tier = classify_single_evidence_tier(item)
        pol = _observation_polarity(item)
        if tier == EVIDENCE_CLASS_DIRECT_WITNESS:
            if pol == "positive":
                direct_pos.append(item.evidence_id)
            elif pol == "negative":
                direct_neg.append(item.evidence_id)
        elif tier == EVIDENCE_CLASS_STATIC_REACHABILITY:
            if pol == "positive":
                static_pos.append(item.evidence_id)
        elif tier == EVIDENCE_CLASS_HEURISTIC_INFERENCE:
            if pol == "positive":
                heur_pos.append(item.evidence_id)
        elif tier == EVIDENCE_CLASS_MODEL_HYPOTHESIS:
            model_ids.append(item.evidence_id)

    missing: list[str] = []
    if not evidence:
        missing.append("no_evidence")
    if claim.require_direct_witness and not direct_pos and not direct_neg:
        missing.append("direct_witness_missing")

    # Arm B enforces evidence tiers (prose / model-only cannot confirm),
    # but does NOT yet check cross-origin echo chambers, identity mismatches,
    # inner sample details, or historical conflicts.
    if direct_pos and len(direct_pos) >= claim.min_independent_origins:
        ev_class = EVIDENCE_CLASS_DIRECT_WITNESS
        decision = DECISION_ACCEPT_SUPPORTED
        should_abstain = False
        conf = max(0.75, raw_conf)
    elif direct_neg and not direct_pos:
        ev_class = EVIDENCE_CLASS_DIRECT_WITNESS
        decision = DECISION_REJECT_DISPROVED
        should_abstain = False
        conf = min(0.25, 1.0 - raw_conf)
    elif direct_pos and direct_neg:
        # Arm B does not run full conflict detector; still falls back to naive positive.
        ev_class = EVIDENCE_CLASS_DIRECT_WITNESS
        decision = DECISION_ACCEPT_SUPPORTED
        should_abstain = False
        conf = raw_conf
    elif direct_pos:
        ev_class = EVIDENCE_CLASS_INSUFFICIENT
        decision = DECISION_ABSTAIN_INSUFFICIENT
        should_abstain = True
        missing.append("insufficient_supporting_items")
        conf = raw_conf
    elif static_pos:
        ev_class = EVIDENCE_CLASS_STATIC_REACHABILITY
        decision = DECISION_ABSTAIN_INSUFFICIENT
        should_abstain = True
        conf = raw_conf
    elif heur_pos:
        ev_class = EVIDENCE_CLASS_HEURISTIC_INFERENCE
        decision = DECISION_ABSTAIN_INSUFFICIENT
        should_abstain = True
        conf = raw_conf
    elif model_ids:
        ev_class = EVIDENCE_CLASS_MODEL_HYPOTHESIS
        decision = DECISION_ABSTAIN_INSUFFICIENT
        should_abstain = True
        conf = raw_conf
    else:
        ev_class = EVIDENCE_CLASS_INSUFFICIENT
        decision = DECISION_ABSTAIN_INSUFFICIENT
        should_abstain = True
        conf = raw_conf

    return ClaimAssessment(
        claim_id=claim.claim_id,
        evidence_class=ev_class,
        decision=decision,
        should_abstain=should_abstain,
        calibrated_confidence=max(0.01, min(0.99, conf)),
        raw_confidence=raw_conf,
        supporting_evidence_ids=tuple(direct_pos + static_pos + heur_pos),
        refuting_evidence_ids=tuple(direct_neg),
        conflicts=(),
        missing_requirements=tuple(dict.fromkeys(missing)),
        abstention_reasons=tuple(dict.fromkeys(missing)) if should_abstain else (),
        independence_summary={"evaluated": False, "total_evidence_count": len(evidence)},
        arm=ARM_B_EVIDENCE_CONTRACT,
    )


def _assess_arm_c_or_d(
    claim: ClaimSpec,
    evidence: Sequence[Evidence],
    *,
    calibrated: bool,
) -> ClaimAssessment:
    """Arm C (+ Conflict & Independence) and Arm D (+ Calibrated Confidence)."""
    raw_conf = _raw_confidence_of(claim, evidence)
    evaluator = EvidenceIndependenceEvaluator()

    # Only task/subject-matching evidence counts toward positive support;
    # foreign items are still preserved for conflict detection!
    valid_direct_pos_items: list[Evidence] = []
    valid_direct_neg_items: list[Evidence] = []
    valid_static_items: list[Evidence] = []
    valid_heur_items: list[Evidence] = []
    model_items: list[Evidence] = []

    for item in evidence:
        data = item.data if isinstance(item.data, Mapping) else {}
        if claim.task_id and item.task_id != claim.task_id:
            continue
        ev_subj = str(
            data.get("candidate_id") or data.get("vulnerability_id") or data.get("subject_id") or ""
        ).strip()
        if claim.subject_id and ev_subj and ev_subj != claim.subject_id:
            continue
        run_id = _extract_run_id(item)
        if run_id:
            if claim.expected_run_id and data.get("must_match_run_id") is True and run_id != claim.expected_run_id:
                continue
            if data.get("excluded_run_id") and run_id == str(data["excluded_run_id"]).strip():
                continue
        build_sha = _extract_build_sha(item)
        if build_sha and claim.expected_build_sha256 and build_sha != claim.expected_build_sha256.strip().lower():
            continue
        tier = classify_single_evidence_tier(item)
        pol = _observation_polarity(item)
        if tier == EVIDENCE_CLASS_DIRECT_WITNESS:
            # Check inner sample contradiction before counting as positive!
            inner = data.get("sample_results") or data.get("results")
            inner_failed = isinstance(inner, list) and any(
                isinstance(r, Mapping)
                and str(r.get("status") or "").lower() in _NEGATIVE_ARTIFACT_STATUSES
                for r in inner
            )
            if pol == "positive" and not inner_failed:
                valid_direct_pos_items.append(item)
            elif pol == "negative" or inner_failed:
                valid_direct_neg_items.append(item)
        elif tier == EVIDENCE_CLASS_STATIC_REACHABILITY:
            valid_static_items.append(item)
        elif tier == EVIDENCE_CLASS_HEURISTIC_INFERENCE:
            valid_heur_items.append(item)
        elif tier == EVIDENCE_CLASS_MODEL_HYPOTHESIS:
            model_items.append(item)

    # Audit independence over all evidence AND specifically over positive witnesses
    full_audit = evaluator.audit(evidence)
    pos_audit = evaluator.audit(valid_direct_pos_items)

    conflicts, supporting_ids, refuting_ids = detect_evidence_conflicts(
        claim, evidence, independence_audit=full_audit.as_dict(),
    )
    # Re-stamp exact 100% conflict retention rate into audit summary
    final_audit = evaluator.audit(
        evidence,
        total_detected_conflicts=len(conflicts),
        retained_conflicts=len(conflicts),
    )
    audit_dict = final_audit.as_dict()
    audit_dict["positive_effective_independent_support"] = pos_audit.effective_independent_support
    audit_dict["positive_raw_origin_count"] = pos_audit.raw_observation_origin_count
    audit_dict["positive_independent_run_count"] = pos_audit.independent_run_count

    blocking_codes = {c.code for c in conflicts if c.severity == "blocking"}
    all_codes = {c.code for c in conflicts}
    missing: list[str] = []
    abstention_reasons: list[str] = []

    if not evidence:
        missing.append("no_evidence")
    if claim.require_direct_witness and not valid_direct_pos_items and not valid_direct_neg_items:
        missing.append("direct_witness_missing")
    if valid_direct_pos_items and pos_audit.unknown_origin_count > 0:
        missing.append(f"raw_origin_identity_unknown:{pos_audit.unknown_origin_count}")
    if valid_direct_pos_items and pos_audit.effective_independent_support < claim.min_independent_origins:
        missing.append(
            f"insufficient_independent_origins:{pos_audit.effective_independent_support}<{claim.min_independent_origins}"
        )
    if valid_direct_pos_items and pos_audit.independent_run_count < claim.min_independent_runs:
        missing.append(
            f"insufficient_independent_runs:{pos_audit.independent_run_count}<{claim.min_independent_runs}"
        )

    # Decision policy (strict fail-closed separation of accept / reject / abstain)
    has_direct_conflict = CONFLICT_DIRECT_OBSERVATION in blocking_codes
    has_summary_disproof = CONFLICT_SUMMARY_DETAIL in blocking_codes
    has_identity_conflict = CONFLICT_IDENTITY_MISMATCH in blocking_codes
    has_prov_conflict = CONFLICT_PROVENANCE_GROUP in blocking_codes
    has_cycle_conflict = CONFLICT_ORIGIN_CYCLE in blocking_codes
    has_missing_parent_conflict = CONFLICT_MISSING_PARENT in blocking_codes
    has_invalid_digest_conflict = CONFLICT_INVALID_DIGEST in blocking_codes
    has_synthetic_conflict = CONFLICT_SYNTHETIC_IDENTITY in blocking_codes
    has_hist_conflict = CONFLICT_HISTORICAL_VS_CURRENT in blocking_codes
    has_prose_disproof = CONFLICT_PROSE_VS_ARTIFACT in blocking_codes
    has_shared_origin = CONFLICT_SHARED_ORIGIN_INFLATION in all_codes

    if has_direct_conflict:
        # Both positive and negative direct witnesses exist -> true contradiction -> abstain!
        ev_class = EVIDENCE_CLASS_CONTRADICTORY
        decision = DECISION_ABSTAIN_CONTRADICTORY
        should_abstain = True
        abstention_reasons.append(CONFLICT_DIRECT_OBSERVATION)
        cal_conf = 0.25
    elif has_summary_disproof or (valid_direct_neg_items and not valid_direct_pos_items):
        # Clear unilateral direct disproof (failed artifact, failed inner sample,
        # prose contradicted by failing artifact, or historical pass disproved).
        ev_class = (
            EVIDENCE_CLASS_CONTRADICTORY
            if (has_summary_disproof or has_prose_disproof or has_hist_conflict)
            else EVIDENCE_CLASS_DIRECT_WITNESS
        )
        decision = DECISION_REJECT_DISPROVED
        should_abstain = False
        cal_conf = 0.04
    elif (
        has_identity_conflict
        or has_prov_conflict
        or has_cycle_conflict
        or has_missing_parent_conflict
        or has_invalid_digest_conflict
        or has_synthetic_conflict
    ):
        is_contradictory = has_prov_conflict or has_cycle_conflict
        ev_class = EVIDENCE_CLASS_CONTRADICTORY if is_contradictory else EVIDENCE_CLASS_INSUFFICIENT
        decision = (
            DECISION_ABSTAIN_CONTRADICTORY if is_contradictory else DECISION_ABSTAIN_INSUFFICIENT
        )
        should_abstain = True
        for flag, code in (
            (has_identity_conflict, CONFLICT_IDENTITY_MISMATCH),
            (has_prov_conflict, CONFLICT_PROVENANCE_GROUP),
            (has_cycle_conflict, CONFLICT_ORIGIN_CYCLE),
            (has_missing_parent_conflict, CONFLICT_MISSING_PARENT),
            (has_invalid_digest_conflict, CONFLICT_INVALID_DIGEST),
            (has_synthetic_conflict, CONFLICT_SYNTHETIC_IDENTITY),
        ):
            if flag:
                abstention_reasons.append(code)
        cal_conf = 0.15
    elif has_hist_conflict:
        ev_class = EVIDENCE_CLASS_CONTRADICTORY
        decision = DECISION_ABSTAIN_CONTRADICTORY
        should_abstain = True
        abstention_reasons.append(CONFLICT_HISTORICAL_VS_CURRENT)
        cal_conf = 0.18
    elif (
        valid_direct_pos_items
        and pos_audit.effective_independent_support >= claim.min_independent_origins
        and pos_audit.independent_run_count >= claim.min_independent_runs
        and not blocking_codes
    ):
        ev_class = EVIDENCE_CLASS_DIRECT_WITNESS
        decision = DECISION_ACCEPT_SUPPORTED
        should_abstain = False
        # Bounded calibrated probability: scales gently with independent origins
        # and runs, capped strictly below 1.0 (honest residual uncertainty).
        mean_rel = sum(float(i.reliability) for i in valid_direct_pos_items) / len(valid_direct_pos_items)
        bonus = 0.03 if pos_audit.independent_run_count >= 2 else 0.0
        cal_conf = max(0.86, min(0.95, 0.85 + 0.08 * mean_rel + bonus))
    elif valid_direct_pos_items:
        # Direct witness exists, but independent origins or runs are insufficient
        # (e.g. 3 agents echoing 1 shared raw log!).
        ev_class = EVIDENCE_CLASS_INSUFFICIENT
        decision = DECISION_ABSTAIN_INSUFFICIENT
        should_abstain = True
        abstention_reasons.extend(missing)
        if has_shared_origin:
            abstention_reasons.append(CONFLICT_SHARED_ORIGIN_INFLATION)
        cal_conf = 0.22
    elif valid_static_items:
        ev_class = EVIDENCE_CLASS_STATIC_REACHABILITY
        decision = DECISION_ABSTAIN_INSUFFICIENT
        should_abstain = True
        abstention_reasons.append("static_reachability_without_direct_witness")
        cal_conf = 0.30
    elif valid_heur_items:
        ev_class = EVIDENCE_CLASS_HEURISTIC_INFERENCE
        decision = DECISION_ABSTAIN_INSUFFICIENT
        should_abstain = True
        abstention_reasons.append("heuristic_only_without_direct_witness")
        cal_conf = 0.20
    elif model_items:
        ev_class = EVIDENCE_CLASS_MODEL_HYPOTHESIS
        decision = DECISION_ABSTAIN_INSUFFICIENT
        should_abstain = True
        abstention_reasons.append("model_hypothesis_only")
        cal_conf = 0.12
    else:
        ev_class = EVIDENCE_CLASS_INSUFFICIENT
        decision = DECISION_ABSTAIN_INSUFFICIENT
        should_abstain = True
        abstention_reasons.extend(missing or ["insufficient_evidence"])
        cal_conf = 0.10

    if calibrated:
        final_conf = cal_conf
        arm_name = ARM_D_CALIBRATED_RELIABILITY
    else:
        # Arm C keeps Arm C's strict conflict/independence decisions while
        # retaining raw uncalibrated confidence to isolate Arm D's calibration gain.
        if decision == DECISION_REJECT_DISPROVED:
            final_conf = max(0.15, min(0.45, 1.0 - raw_conf))
        elif decision == DECISION_ACCEPT_SUPPORTED:
            final_conf = max(0.70, raw_conf)
        else:
            final_conf = raw_conf
        arm_name = ARM_C_CONFLICT_AND_INDEPENDENCE

    return ClaimAssessment(
        claim_id=claim.claim_id,
        evidence_class=ev_class,
        decision=decision,
        should_abstain=should_abstain,
        calibrated_confidence=max(0.01, min(0.99, final_conf)),
        raw_confidence=raw_conf,
        supporting_evidence_ids=tuple(supporting_ids),
        refuting_evidence_ids=tuple(refuting_ids),
        conflicts=tuple(conflicts),
        missing_requirements=tuple(dict.fromkeys(missing)),
        abstention_reasons=tuple(dict.fromkeys(abstention_reasons)),
        independence_summary=audit_dict,
        arm=arm_name,
    )


def assess_claim_reliability(
    claim: ClaimSpec,
    evidence: Sequence[Evidence],
    *,
    arm: str = ARM_D_CALIBRATED_RELIABILITY,
) -> ClaimAssessment:
    """Evaluate one claim under the requested ablation arm (A / B / C / D)."""
    if arm == ARM_A_BASELINE:
        return _assess_arm_a_baseline(claim, evidence)
    if arm == ARM_B_EVIDENCE_CONTRACT:
        return _assess_arm_b_contract(claim, evidence)
    if arm == ARM_C_CONFLICT_AND_INDEPENDENCE:
        return _assess_arm_c_or_d(claim, evidence, calibrated=False)
    if arm == ARM_D_CALIBRATED_RELIABILITY:
        return _assess_arm_c_or_d(claim, evidence, calibrated=True)
    raise ValueError(f"unknown reliability ablation arm: {arm!r}")


def assessment_to_calibration_sample(
    assessment: ClaimAssessment,
    *,
    ground_truth_valid: bool,
    group: str = "",
) -> CalibrationSample:
    """Convert a ``ClaimAssessment`` into a ``CalibrationSample``."""
    predicted_positive = assessment.decision == DECISION_ACCEPT_SUPPORTED
    return CalibrationSample(
        sample_id=assessment.claim_id,
        confidence=assessment.calibrated_confidence,
        outcome=bool(ground_truth_valid),
        abstained=assessment.should_abstain,
        predicted_positive=predicted_positive,
        evidence_class=assessment.evidence_class,
        group=group,
    )
