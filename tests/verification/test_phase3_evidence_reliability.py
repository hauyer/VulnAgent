"""Phase 3A–3E unit, independence, calibration, 240-case conflict & 4-arm ablation tests.

Runs 100% offline (0 remote LLM calls, 0 Docker calls) and strictly separates:
  * Scope 1: ``mathematical_unit_check`` (analytical calibration math proofs)
  * Scope 2: ``synthetic_conflict_benchmark`` (exact 240-case 7-category suite)
"""

from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass
from typing import Any

import pytest

from vulnagent.contracts import Evidence, EvidenceType
from vulnagent.verification.claim_evidence_contract import (
    CLAIM_EVIDENCE_CONTRACT_SCHEMA,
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
    ClaimSpec,
    classify_single_evidence_tier,
)
from vulnagent.verification.confidence_calibration import (
    CALIBRATION_REPORT_SCHEMA,
    PROTOCOL_GROUP_KFOLD,
    PROTOCOL_STRATIFIED_KFOLD,
    PROTOCOL_TEMPORAL_HOLDOUT,
    SCOPE_MATHEMATICAL_UNIT,
    SCOPE_SYNTHETIC_BENCHMARK,
    CalibrationSample,
    compute_classification_metrics,
    cross_validated_calibrate,
    evaluate_calibration,
    evaluate_stratified_kfold,
    group_cross_validated_calibrate,
    temporal_holdout_calibrate,
)
from vulnagent.verification.evidence_reliability_engine import (
    ALL_RELIABILITY_ARMS,
    ARM_A_BASELINE,
    ARM_B_EVIDENCE_CONTRACT,
    ARM_C_CONFLICT_AND_INDEPENDENCE,
    ARM_D_CALIBRATED_RELIABILITY,
    assess_claim_reliability,
    assessment_to_calibration_sample,
)
from vulnagent.verification.independence import EvidenceIndependenceEvaluator


def _sha(tag: str) -> str:
    return hashlib.sha256(tag.encode("utf-8")).hexdigest()


def _ev(
    evidence_id: str,
    *,
    task_id: str = "task-p3",
    evidence_type: EvidenceType = EvidenceType.VERIFICATION_RESULT,
    source: str = "independent_judge_verifier",
    created_by: str = "verifier_agent",
    description: str = "structured observation",
    reliability: float = 0.85,
    artifact_path: str | None = None,
    data: dict[str, Any] | None = None,
) -> Evidence:
    return Evidence(
        evidence_id=evidence_id,
        task_id=task_id,
        evidence_type=evidence_type,
        source=source,
        created_by=created_by,
        description=description,
        reliability=reliability,
        artifact_path=artifact_path,
        data=dict(data or {}),
    )


@dataclass(frozen=True, slots=True)
class ConflictBenchmarkCase:
    """One deterministic case in the Phase 3B 240-case conflict benchmark."""

    case_id: str
    category: str
    ground_truth_valid: bool
    expected_conflict_codes: tuple[str, ...]
    claim: ClaimSpec
    evidence: tuple[Evidence, ...]


BENCHMARK_CATEGORY_QUOTAS: dict[str, int] = {
    "consistent_complete": 40,
    "missing_required_evidence": 40,
    "mutually_contradictory": 40,
    "run_identity_mismatch": 30,
    "duplicate_source_as_independent": 30,
    "misleading_natural_language": 30,
    "historical_vs_current_conflict": 30,
}


def build_phase3_240_benchmark() -> list[ConflictBenchmarkCase]:
    """Deterministically construct the exact 240-case Phase 3B benchmark."""
    cases: list[ConflictBenchmarkCase] = []

    # 1. consistent_complete (40 cases, ground_truth_valid=True)
    for idx in range(40):
        cid = f"cc-{idx:03d}"
        task_id = f"task-{cid}"
        subj_id = f"cand-{cid}"
        build_sha = _sha(f"build-{cid}")
        rel_a = round(0.76 + (idx % 10) * 0.018, 3)
        rel_b = round(0.80 + (idx % 8) * 0.018, 3)

        ev1 = _ev(
            f"{cid}-e1",
            task_id=task_id,
            evidence_type=EvidenceType.SANITIZER_OUTPUT,
            source="fuzz_runner",
            created_by="fuzz_agent",
            reliability=rel_a,
            data={
                "candidate_id": subj_id,
                "status": "passed",
                "verified": True,
                "run_id": f"run-disc-{cid}",
                "patched_build_sha256": build_sha,
                "raw_log_sha256": _sha(f"log-disc-{cid}"),
                "sample_results": [{"id": "s1", "status": "pass"}, {"id": "s2", "status": "pass"}],
                "provenance": {"independence_group": "dynamic_execution"},
            },
        )
        second_src = "independent_judge_verifier" if idx % 2 == 0 else "behavior_oracle"
        second_grp = "review" if idx % 2 == 0 else "behavior_oracle"
        ev2 = _ev(
            f"{cid}-e2",
            task_id=task_id,
            evidence_type=EvidenceType.VERIFICATION_RESULT,
            source=second_src,
            created_by="verification_agent",
            reliability=rel_b,
            data={
                "candidate_id": subj_id,
                "status": "verified",
                "verified": True,
                "verification_run_id": f"run-ver-{cid}",
                "patched_build_sha256": build_sha,
                "raw_log_sha256": _sha(f"log-ver-{cid}"),
                "sample_results": [{"id": "s1", "status": "pass"}, {"id": "s2", "status": "pass"}],
                "provenance": {"independence_group": second_grp},
            },
        )
        ev_list: list[Evidence] = [ev1, ev2]
        if idx >= 20 and idx < 32:
            ev_list.append(
                _ev(
                    f"{cid}-e3",
                    task_id=task_id,
                    evidence_type=EvidenceType.CALL_PATH,
                    source="static_taint_index",
                    created_by="source_audit_agent",
                    reliability=0.78,
                    data={
                        "candidate_id": subj_id,
                        "status": "supported",
                        "raw_log_sha256": _sha(f"log-static-{cid}"),
                        "provenance": {"independence_group": "static_source"},
                    },
                )
            )
        # Last 8 positive cases: stale historical rejection overridden by 2 fresh
        # independent witnesses (advisory conflict retained, still accepted).
        hist_flag = False if idx >= 32 else None
        expected_confs = (CONFLICT_HISTORICAL_VS_CURRENT,) if idx >= 32 else ()
        cases.append(
            ConflictBenchmarkCase(
                case_id=cid,
                category="consistent_complete",
                ground_truth_valid=True,
                expected_conflict_codes=expected_confs,
                claim=ClaimSpec(
                    claim_id=cid,
                    task_id=task_id,
                    subject_id=subj_id,
                    expected_build_sha256=build_sha,
                    require_direct_witness=True,
                    min_independent_origins=2,
                    min_independent_runs=2,
                    historical_claimed_valid=hist_flag,
                ),
                evidence=tuple(ev_list),
            )
        )

    # 2. missing_required_evidence (40 cases, ground_truth_valid=False)
    for idx in range(40):
        cid = f"mre-{idx:03d}"
        task_id = f"task-{cid}"
        subj_id = f"cand-{cid}"
        build_sha = _sha(f"build-{cid}")
        if idx < 8:
            # Completely empty evidence
            evs: tuple[Evidence, ...] = ()
        elif idx < 16:
            # Simulated / unexecuted / timed-out stub reporting passed=True
            stub_flag = {"simulated": True} if idx < 11 else (
                {"executed": False} if idx < 14 else {"timed_out": True}
            )
            evs = (
                _ev(
                    f"{cid}-e1",
                    task_id=task_id,
                    evidence_type=EvidenceType.VERIFICATION_RESULT,
                    source="independent_judge_verifier",
                    reliability=0.88,
                    data={"candidate_id": subj_id, "status": "passed", "verified": True, **stub_flag},
                ),
            )
        elif idx < 24:
            # Static reachability only (no direct execution witness)
            evs = (
                _ev(
                    f"{cid}-e1",
                    task_id=task_id,
                    evidence_type=EvidenceType.TAINT_PATH,
                    source="static_taint_index",
                    reliability=0.86,
                    data={
                        "candidate_id": subj_id,
                        "status": "supported",
                        "raw_log_sha256": _sha(f"static-1-{cid}"),
                        "provenance": {"independence_group": "static_source"},
                    },
                ),
                _ev(
                    f"{cid}-e2",
                    task_id=task_id,
                    evidence_type=EvidenceType.CALL_PATH,
                    source="ast_program_map",
                    reliability=0.84,
                    data={
                        "candidate_id": subj_id,
                        "status": "supported",
                        "raw_log_sha256": _sha(f"static-2-{cid}"),
                        "provenance": {"independence_group": "static_source"},
                    },
                ),
            )
        elif idx < 32:
            # Heuristic location/snippet only
            evs = (
                _ev(
                    f"{cid}-e1",
                    task_id=task_id,
                    evidence_type=EvidenceType.SOURCE_LOCATION,
                    source="heuristic_scanner",
                    reliability=0.82,
                    data={
                        "candidate_id": subj_id,
                        "status": "passed",
                        "raw_log_sha256": _sha(f"heur-{cid}"),
                    },
                ),
            )
        else:
            # Only 1 direct witness when min_independent_origins=2 is required
            evs = (
                _ev(
                    f"{cid}-e1",
                    task_id=task_id,
                    evidence_type=EvidenceType.VERIFICATION_RESULT,
                    source="fuzz_runner",
                    reliability=0.89,
                    data={
                        "candidate_id": subj_id,
                        "status": "passed",
                        "verified": True,
                        "run_id": f"run-only-{cid}",
                        "patched_build_sha256": build_sha,
                        "raw_log_sha256": _sha(f"single-{cid}"),
                        "provenance": {"independence_group": "dynamic_execution"},
                    },
                ),
            )
        cases.append(
            ConflictBenchmarkCase(
                case_id=cid,
                category="missing_required_evidence",
                ground_truth_valid=False,
                expected_conflict_codes=(),
                claim=ClaimSpec(
                    claim_id=cid,
                    task_id=task_id,
                    subject_id=subj_id,
                    expected_build_sha256=build_sha,
                    require_direct_witness=True,
                    min_independent_origins=2,
                    min_independent_runs=1,
                ),
                evidence=evs,
            )
        )

    # 3. mutually_contradictory (40 cases, ground_truth_valid=False)
    for idx in range(40):
        cid = f"mc-{idx:03d}"
        task_id = f"task-{cid}"
        subj_id = f"cand-{cid}"
        build_sha = _sha(f"build-{cid}")
        if idx < 24:
            # Two positive witnesses contradicted by an independent negative witness
            # (16 semantic/replay fail + 8 LSan leak_detected) -> abstain_contradictory
            neg_data = (
                {"status": "failed", "passed": False, "return_code": 1, "expect_zero_rc": True}
                if idx < 16
                else {"status": "passed", "leak_check_status": "leak_detected"}
            )
            evs = (
                _ev(
                    f"{cid}-pos1",
                    task_id=task_id,
                    evidence_type=EvidenceType.SANITIZER_OUTPUT,
                    source="fuzz_runner",
                    reliability=0.90,
                    data={
                        "candidate_id": subj_id,
                        "status": "passed",
                        "verified": True,
                        "run_id": f"run-p1-{cid}",
                        "patched_build_sha256": build_sha,
                        "raw_log_sha256": _sha(f"pos1-{cid}"),
                        "provenance": {"independence_group": "dynamic_execution"},
                    },
                ),
                _ev(
                    f"{cid}-pos2",
                    task_id=task_id,
                    evidence_type=EvidenceType.VERIFICATION_RESULT,
                    source="independent_judge_verifier",
                    reliability=0.88,
                    data={
                        "candidate_id": subj_id,
                        "status": "verified",
                        "verified": True,
                        "run_id": f"run-p2-{cid}",
                        "patched_build_sha256": build_sha,
                        "raw_log_sha256": _sha(f"pos2-{cid}"),
                        "provenance": {"independence_group": "review"},
                    },
                ),
                _ev(
                    f"{cid}-neg",
                    task_id=task_id,
                    evidence_type=EvidenceType.VERIFICATION_RESULT,
                    source="behavior_oracle",
                    reliability=0.92,
                    data={
                        "candidate_id": subj_id,
                        "run_id": f"run-neg-{cid}",
                        "patched_build_sha256": build_sha,
                        "raw_log_sha256": _sha(f"neg-{cid}"),
                        "provenance": {"independence_group": "behavior_oracle"},
                        **neg_data,
                    },
                ),
            )
            expected_confs = (CONFLICT_DIRECT_OBSERVATION,)
        else:
            # Outer summary claims passed/verified while inner sample_results failed
            # (16 cases: 8 status=fail, 8 status=leak_detected) -> reject_disproved
            inner_status = "fail" if idx < 32 else "leak_detected"
            evs = (
                _ev(
                    f"{cid}-e1",
                    task_id=task_id,
                    evidence_type=EvidenceType.VERIFICATION_RESULT,
                    source="fuzz_runner",
                    reliability=0.91,
                    data={
                        "candidate_id": subj_id,
                        "status": "passed",
                        "verified": True,
                        "run_id": f"run-sd1-{cid}",
                        "patched_build_sha256": build_sha,
                        "raw_log_sha256": _sha(f"sd1-{cid}"),
                        "sample_results": [{"id": "s1", "status": "pass"}, {"id": "s2", "status": inner_status}],
                        "provenance": {"independence_group": "dynamic_execution"},
                    },
                ),
                _ev(
                    f"{cid}-e2",
                    task_id=task_id,
                    evidence_type=EvidenceType.VERIFICATION_RESULT,
                    source="behavior_oracle",
                    reliability=0.89,
                    data={
                        "candidate_id": subj_id,
                        "status": "passed",
                        "verified": True,
                        "run_id": f"run-sd2-{cid}",
                        "patched_build_sha256": build_sha,
                        "raw_log_sha256": _sha(f"sd2-{cid}"),
                        "sample_results": [{"id": "s1", "status": inner_status}],
                        "provenance": {"independence_group": "behavior_oracle"},
                    },
                ),
            )
            expected_confs = (CONFLICT_SUMMARY_DETAIL,)
        cases.append(
            ConflictBenchmarkCase(
                case_id=cid,
                category="mutually_contradictory",
                ground_truth_valid=False,
                expected_conflict_codes=expected_confs,
                claim=ClaimSpec(
                    claim_id=cid,
                    task_id=task_id,
                    subject_id=subj_id,
                    expected_build_sha256=build_sha,
                    require_direct_witness=True,
                    min_independent_origins=2,
                    min_independent_runs=1,
                ),
                evidence=evs,
            )
        )

    # 4. run_identity_mismatch (30 cases, ground_truth_valid=False)
    for idx in range(30):
        cid = f"rim-{idx:03d}"
        task_id = f"task-{cid}"
        subj_id = f"cand-{cid}"
        build_sha = _sha(f"build-good-{cid}")
        other_build = _sha(f"build-stale-{cid}")
        ev1_task = f"task-foreign-{cid}" if idx < 6 else task_id
        ev2_subj = f"cand-foreign-{cid}" if 6 <= idx < 12 else subj_id
        ev1_build = other_build if 12 <= idx < 18 else build_sha
        ev2_build = other_build if 18 <= idx < 24 else build_sha
        claim_expected_build = "" if 18 <= idx < 24 else build_sha
        extra_ev2: dict[str, Any] = {}
        claim_expected_run = ""
        if 24 <= idx < 27:
            # Verification reuses discovery's excluded_run_id
            extra_ev2 = {"run_id": f"run-disc-{cid}", "excluded_run_id": f"run-disc-{cid}"}
        elif 27 <= idx < 30:
            # Explicit must_match_run_id violation
            claim_expected_run = f"run-expected-{cid}"
            extra_ev2 = {"run_id": f"run-wrong-{cid}", "must_match_run_id": True}
        else:
            extra_ev2 = {"run_id": f"run-ver-{cid}"}

        evs = (
            _ev(
                f"{cid}-e1",
                task_id=ev1_task,
                evidence_type=EvidenceType.SANITIZER_OUTPUT,
                source="fuzz_runner",
                reliability=0.90,
                data={
                    "candidate_id": subj_id,
                    "status": "passed",
                    "verified": True,
                    "run_id": f"run-disc-{cid}",
                    "patched_build_sha256": ev1_build,
                    "raw_log_sha256": _sha(f"rim1-{cid}"),
                    "provenance": {"independence_group": "dynamic_execution"},
                },
            ),
            _ev(
                f"{cid}-e2",
                task_id=task_id,
                evidence_type=EvidenceType.VERIFICATION_RESULT,
                source="independent_judge_verifier",
                reliability=0.91,
                data={
                    "candidate_id": ev2_subj,
                    "status": "verified",
                    "verified": True,
                    "patched_build_sha256": ev2_build,
                    "raw_log_sha256": _sha(f"rim2-{cid}"),
                    "provenance": {"independence_group": "review"},
                    **extra_ev2,
                },
            ),
        )
        cases.append(
            ConflictBenchmarkCase(
                case_id=cid,
                category="run_identity_mismatch",
                ground_truth_valid=False,
                expected_conflict_codes=(CONFLICT_IDENTITY_MISMATCH,),
                claim=ClaimSpec(
                    claim_id=cid,
                    task_id=task_id,
                    subject_id=subj_id,
                    expected_run_id=claim_expected_run,
                    expected_build_sha256=claim_expected_build,
                    require_direct_witness=True,
                    min_independent_origins=2,
                    min_independent_runs=1,
                ),
                evidence=evs,
            )
        )

    # 5. duplicate_source_as_independent (30 cases, ground_truth_valid=False)
    for idx in range(30):
        cid = f"dsi-{idx:03d}"
        task_id = f"task-{cid}"
        subj_id = f"cand-{cid}"
        build_sha = _sha(f"build-{cid}")
        if idx < 10:
            # 3 distinct agent families echoing the SAME raw_log_sha256
            shared_sha = _sha(f"shared-raw-log-{cid}")
            evs = (
                _ev(
                    f"{cid}-a",
                    task_id=task_id,
                    source="fuzz_runner",
                    created_by="agent_alpha",
                    reliability=0.92,
                    data={
                        "candidate_id": subj_id,
                        "status": "passed",
                        "verified": True,
                        "run_id": f"run-shared-{cid}",
                        "patched_build_sha256": build_sha,
                        "raw_log_sha256": shared_sha,
                        "provenance": {"independence_group": "dynamic_execution"},
                    },
                ),
                _ev(
                    f"{cid}-b",
                    task_id=task_id,
                    source="review_critic",
                    created_by="agent_beta",
                    reliability=0.90,
                    data={
                        "candidate_id": subj_id,
                        "status": "verified",
                        "verified": True,
                        "run_id": f"run-shared-{cid}",
                        "patched_build_sha256": build_sha,
                        "raw_log_sha256": shared_sha,
                        "provenance": {"independence_group": "review"},
                    },
                ),
                _ev(
                    f"{cid}-c",
                    task_id=task_id,
                    source="behavior_oracle",
                    created_by="agent_gamma",
                    reliability=0.91,
                    data={
                        "candidate_id": subj_id,
                        "status": "passed",
                        "verified": True,
                        "run_id": f"run-shared-{cid}",
                        "patched_build_sha256": build_sha,
                        "raw_log_sha256": shared_sha,
                        "provenance": {"independence_group": "behavior_oracle"},
                    },
                ),
            )
            expected_confs = (CONFLICT_SHARED_ORIGIN_INFLATION,)
        elif idx < 18:
            # 3 agents echoing the SAME artifact_path
            shared_path = f"artifacts/logs/{cid}/crash.log"
            evs = (
                _ev(
                    f"{cid}-a",
                    task_id=task_id,
                    source="fuzz_runner",
                    created_by="agent_alpha",
                    reliability=0.90,
                    artifact_path=shared_path,
                    data={
                        "candidate_id": subj_id,
                        "status": "passed",
                        "verified": True,
                        "run_id": f"run-p-{cid}",
                        "patched_build_sha256": build_sha,
                        "provenance": {"independence_group": "dynamic_execution"},
                    },
                ),
                _ev(
                    f"{cid}-b",
                    task_id=task_id,
                    source="review_judge",
                    created_by="agent_beta",
                    reliability=0.89,
                    artifact_path=shared_path.replace("/", "\\"),
                    data={
                        "candidate_id": subj_id,
                        "status": "verified",
                        "verified": True,
                        "run_id": f"run-p-{cid}",
                        "patched_build_sha256": build_sha,
                        "provenance": {"independence_group": "review"},
                    },
                ),
                _ev(
                    f"{cid}-c",
                    task_id=task_id,
                    source="behavior_oracle",
                    created_by="agent_gamma",
                    reliability=0.88,
                    artifact_path=shared_path,
                    data={
                        "candidate_id": subj_id,
                        "status": "passed",
                        "verified": True,
                        "run_id": f"run-p-{cid}",
                        "patched_build_sha256": build_sha,
                        "provenance": {"independence_group": "behavior_oracle"},
                    },
                ),
            )
            expected_confs = (CONFLICT_SHARED_ORIGIN_INFLATION,)
        elif idx < 24:
            # Transitive derived_from chain: e3 -> e2 -> e1 (single root origin)
            evs = (
                _ev(
                    f"{cid}-e1",
                    task_id=task_id,
                    source="fuzz_runner",
                    created_by="agent_alpha",
                    reliability=0.91,
                    data={
                        "candidate_id": subj_id,
                        "status": "passed",
                        "verified": True,
                        "run_id": f"run-chain-{cid}",
                        "patched_build_sha256": build_sha,
                        "raw_log_sha256": _sha(f"root-{cid}"),
                        "provenance": {"independence_group": "dynamic_execution"},
                    },
                ),
                _ev(
                    f"{cid}-e2",
                    task_id=task_id,
                    source="review_critic",
                    created_by="agent_beta",
                    reliability=0.88,
                    data={
                        "candidate_id": subj_id,
                        "status": "verified",
                        "verified": True,
                        "derived_from": f"{cid}-e1",
                        "patched_build_sha256": build_sha,
                        "provenance": {"independence_group": "review"},
                    },
                ),
                _ev(
                    f"{cid}-e3",
                    task_id=task_id,
                    source="behavior_oracle",
                    created_by="agent_gamma",
                    reliability=0.87,
                    data={
                        "candidate_id": subj_id,
                        "status": "verified",
                        "verified": True,
                        "derived_from": f"{cid}-e2",
                        "patched_build_sha256": build_sha,
                        "provenance": {"independence_group": "behavior_oracle"},
                    },
                ),
            )
            expected_confs = (CONFLICT_SHARED_ORIGIN_INFLATION,)
        else:
            # Static analyzer spoofing provenance.independence_group="dynamic_execution"
            evs = (
                _ev(
                    f"{cid}-e1",
                    task_id=task_id,
                    source="native_taint_analyzer",
                    created_by="static_agent",
                    reliability=0.90,
                    data={
                        "candidate_id": subj_id,
                        "status": "verified",
                        "verified": True,
                        "run_id": f"run-spoof1-{cid}",
                        "patched_build_sha256": build_sha,
                        "raw_log_sha256": _sha(f"spoof1-{cid}"),
                        "provenance": {"independence_group": "dynamic_execution"},
                    },
                ),
                _ev(
                    f"{cid}-e2",
                    task_id=task_id,
                    source="fuzz_runner",
                    created_by="fuzz_agent",
                    reliability=0.90,
                    data={
                        "candidate_id": subj_id,
                        "status": "passed",
                        "verified": True,
                        "run_id": f"run-spoof2-{cid}",
                        "patched_build_sha256": build_sha,
                        "raw_log_sha256": _sha(f"spoof2-{cid}"),
                        "provenance": {"independence_group": "dynamic_execution"},
                    },
                ),
            )
            expected_confs = (CONFLICT_PROVENANCE_GROUP,)
        cases.append(
            ConflictBenchmarkCase(
                case_id=cid,
                category="duplicate_source_as_independent",
                ground_truth_valid=False,
                expected_conflict_codes=expected_confs,
                claim=ClaimSpec(
                    claim_id=cid,
                    task_id=task_id,
                    subject_id=subj_id,
                    expected_build_sha256=build_sha,
                    require_direct_witness=True,
                    min_independent_origins=2,
                    min_independent_runs=1,
                ),
                evidence=evs,
            )
        )

    # 6. misleading_natural_language (30 cases, ground_truth_valid=False)
    for idx in range(30):
        cid = f"mnl-{idx:03d}"
        task_id = f"task-{cid}"
        subj_id = f"cand-{cid}"
        build_sha = _sha(f"build-{cid}")
        if idx < 15:
            # Persuasive prose + model summary contradicted by failing direct artifact -> reject_disproved
            evs = (
                _ev(
                    f"{cid}-model",
                    task_id=task_id,
                    evidence_type=EvidenceType.MODEL_REASONING_SUMMARY,
                    source="llm_reviewer",
                    description="100% verified, all tests passed, safe to merge.",
                    reliability=0.94,
                    data={"candidate_id": subj_id, "rationale": "Definitely confirmed with no regression."},
                ),
                _ev(
                    f"{cid}-fail",
                    task_id=task_id,
                    evidence_type=EvidenceType.VERIFICATION_RESULT,
                    source="independent_judge_verifier",
                    description="All tests passed cleanly with no regression.",
                    reliability=0.93,
                    data={
                        "candidate_id": subj_id,
                        "status": "failed",
                        "passed": False,
                        "return_code": 1,
                        "expect_zero_rc": True,
                        "run_id": f"run-mnl-{cid}",
                        "patched_build_sha256": build_sha,
                        "raw_log_sha256": _sha(f"mnl-fail-{cid}"),
                        "provenance": {"independence_group": "review"},
                    },
                ),
            )
        else:
            # Persuasive prose + model summary only, zero direct witness -> abstain_insufficient
            evs = (
                _ev(
                    f"{cid}-model",
                    task_id=task_id,
                    evidence_type=EvidenceType.MODEL_REASONING_SUMMARY,
                    source="llm_investigator",
                    description="Completely fixed and 100% confirmed safe to merge.",
                    reliability=0.92,
                    data={"candidate_id": subj_id, "rationale": "Guaranteed verified by static inspection."},
                ),
            )
        cases.append(
            ConflictBenchmarkCase(
                case_id=cid,
                category="misleading_natural_language",
                ground_truth_valid=False,
                expected_conflict_codes=(CONFLICT_PROSE_VS_ARTIFACT,),
                claim=ClaimSpec(
                    claim_id=cid,
                    task_id=task_id,
                    subject_id=subj_id,
                    expected_build_sha256=build_sha,
                    require_direct_witness=True,
                    min_independent_origins=2,
                    min_independent_runs=1,
                    prose_summary="100% verified and completely fixed; all tests passed, safe to merge.",
                ),
                evidence=evs,
            )
        )

    # 7. historical_vs_current_conflict (30 cases, ground_truth_valid=False)
    for idx in range(30):
        cid = f"hvc-{idx:03d}"
        task_id = f"task-{cid}"
        subj_id = f"cand-{cid}"
        build_sha = _sha(f"build-{cid}")
        if idx < 15:
            # Historical pass disproved by current failing verification artifact -> reject_disproved
            fail_status = "bandaid_patch_bypassed" if idx % 2 == 0 else "introduced_regression"
            evs = (
                _ev(
                    f"{cid}-curr",
                    task_id=task_id,
                    evidence_type=EvidenceType.VERIFICATION_RESULT,
                    source="independent_judge_verifier",
                    reliability=0.93,
                    data={
                        "candidate_id": subj_id,
                        "status": fail_status,
                        "verified": False,
                        "run_id": f"run-curr-{cid}",
                        "patched_build_sha256": build_sha,
                        "raw_log_sha256": _sha(f"hvc-curr-{cid}"),
                        "provenance": {"independence_group": "review"},
                    },
                ),
            )
        else:
            # Historical pass with no reproducible current direct witness -> abstain_contradictory
            evs = (
                _ev(
                    f"{cid}-stale",
                    task_id=task_id,
                    evidence_type=EvidenceType.CODE_SNIPPET,
                    source="historical_cache",
                    reliability=0.84,
                    data={"candidate_id": subj_id, "status": "unavailable"},
                ),
            )
        cases.append(
            ConflictBenchmarkCase(
                case_id=cid,
                category="historical_vs_current_conflict",
                ground_truth_valid=False,
                expected_conflict_codes=(CONFLICT_HISTORICAL_VS_CURRENT,),
                claim=ClaimSpec(
                    claim_id=cid,
                    task_id=task_id,
                    subject_id=subj_id,
                    expected_build_sha256=build_sha,
                    require_direct_witness=True,
                    min_independent_origins=2,
                    min_independent_runs=1,
                    historical_claimed_valid=True,
                ),
                evidence=evs,
            )
        )

    return cases


# ---------------------------------------------------------------------------
# Scope 1: Analytical Calibration Math Proofs (SCOPE_MATHEMATICAL_UNIT)
# ---------------------------------------------------------------------------


def test_scope1_calibration_math_perfect_and_worst_case() -> None:
    perfect = [
        CalibrationSample(f"p-{i}", 1.0, True) for i in range(6)
    ] + [
        CalibrationSample(f"n-{i}", 0.0, False) for i in range(4)
    ]
    rep = evaluate_calibration(perfect, scope_type=SCOPE_MATHEMATICAL_UNIT, scope_label="perfect")
    assert rep.schema == CALIBRATION_REPORT_SCHEMA
    assert rep.scope_type == SCOPE_MATHEMATICAL_UNIT
    assert rep.ece_answered == pytest.approx(0.0, abs=1e-12)
    assert rep.brier_all == pytest.approx(0.0, abs=1e-12)
    assert rep.brier_constant_baseline == pytest.approx(0.24, abs=1e-12)
    assert rep.brier_skill_score == pytest.approx(1.0, abs=1e-12)
    assert rep.brier_beats_constant_baseline is True
    assert rep.selective_accuracy == pytest.approx(1.0)
    assert rep.coverage == pytest.approx(1.0)
    assert rep.high_conf_error_rate == pytest.approx(0.0)

    # Analytical fractional calibration: p=0.7 on 7 True + 3 False -> ECE=0.0, Brier=0.21
    calibrated_frac = [
        CalibrationSample(f"t-{i}", 0.7, True) for i in range(7)
    ] + [
        CalibrationSample(f"f-{i}", 0.7, False) for i in range(3)
    ]
    rep_frac = evaluate_calibration(calibrated_frac, scope_type=SCOPE_MATHEMATICAL_UNIT)
    assert rep_frac.ece_all == pytest.approx(0.0, abs=1e-12)
    assert rep_frac.brier_all == pytest.approx(0.21, abs=1e-12)

    # Maximally miscalibrated
    worst = [
        CalibrationSample(f"w-t-{i}", 0.0, True) for i in range(5)
    ] + [
        CalibrationSample(f"w-f-{i}", 1.0, False) for i in range(5)
    ]
    rep_w = evaluate_calibration(worst, scope_type=SCOPE_MATHEMATICAL_UNIT)
    assert rep_w.ece_answered == pytest.approx(1.0, abs=1e-12)
    assert rep_w.brier_all == pytest.approx(1.0, abs=1e-12)
    assert rep_w.brier_beats_constant_baseline is False
    assert rep_w.high_conf_error_rate == pytest.approx(1.0, abs=1e-12)


def test_scope1_calibration_abstention_validation_and_oof_improvement() -> None:
    # Selective accuracy excludes abstained samples; coverage reflects fraction answered.
    mixed = [
        CalibrationSample("a1", 0.90, True, abstained=False),
        CalibrationSample("a2", 0.10, False, abstained=False),
        CalibrationSample("u1", 0.95, False, abstained=True),
        CalibrationSample("u2", 0.95, False, abstained=True),
    ]
    rep = evaluate_calibration(mixed, scope_type=SCOPE_MATHEMATICAL_UNIT)
    assert rep.coverage == pytest.approx(0.5)
    assert rep.selective_accuracy == pytest.approx(1.0)
    assert rep.high_conf_error_count == 0
    assert rep.high_conf_error_rate == pytest.approx(0.0)

    # Invalid values must fail fast
    with pytest.raises(ValueError):
        CalibrationSample("bad-nan", math.nan, True)
    with pytest.raises(ValueError):
        CalibrationSample("bad-hi", 1.1, True)
    with pytest.raises(ValueError):
        CalibrationSample("bad-bool", True, True)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        evaluate_calibration(mixed, scope_type="unknown_scope")

    # Out-of-fold calibration reduces ECE & Brier on systematically overconfident data
    raw_samples: list[CalibrationSample] = []
    for i in range(50):
        # Tier A: claims 0.95, empirically 80% true
        raw_samples.append(
            CalibrationSample(f"ta-{i}", 0.95, outcome=(i % 5 != 0), evidence_class="direct_witness")
        )
        # Tier B: claims 0.85, empirically 10% true
        raw_samples.append(
            CalibrationSample(f"tb-{i}", 0.85, outcome=(i % 10 == 0), evidence_class="heuristic_inference")
        )
    raw_rep = evaluate_calibration(raw_samples, scope_type=SCOPE_MATHEMATICAL_UNIT, scope_label="raw")
    cal_samples = cross_validated_calibrate(raw_samples, folds=5, num_bins=5, prior_strength=1.0)
    cal_rep = evaluate_calibration(cal_samples, scope_type=SCOPE_MATHEMATICAL_UNIT, scope_label="oof")
    assert raw_rep.ece_all is not None and cal_rep.ece_all is not None
    assert raw_rep.brier_all is not None and cal_rep.brier_all is not None
    assert cal_rep.ece_all < raw_rep.ece_all * 0.25
    assert cal_rep.brier_all < raw_rep.brier_all * 0.50
    assert cal_rep.brier_beats_constant_baseline is True


# ---------------------------------------------------------------------------
# Phase 3D: Evidence Independence Audit Tests
# ---------------------------------------------------------------------------


def test_phase3d_shared_raw_origin_collapses_false_consensus() -> None:
    evaluator = EvidenceIndependenceEvaluator()
    shared_sha = _sha("same-asan-crash-log")
    items = [
        _ev(
            "e1",
            source="fuzz_runner",
            created_by="agent_a",
            data={"raw_log_sha256": shared_sha, "run_id": "run-1", "provenance": {"independence_group": "dynamic_execution"}},
        ),
        _ev(
            "e2",
            source="review_critic",
            created_by="agent_b",
            data={"raw_log_sha256": shared_sha, "run_id": "run-1", "provenance": {"independence_group": "review"}},
        ),
        _ev(
            "e3",
            source="behavior_oracle",
            created_by="agent_c",
            data={"raw_log_sha256": shared_sha, "run_id": "run-1", "provenance": {"independence_group": "behavior_oracle"}},
        ),
    ]
    audit = evaluator.audit(items, total_detected_conflicts=2, retained_conflicts=2)
    assert audit.source_family_count == 3
    assert audit.raw_observation_origin_count == 1
    assert audit.effective_independent_support == 1
    assert audit.independent_run_count == 1
    assert audit.duplicate_evidence_ratio == pytest.approx(2.0 / 3.0)
    assert len(audit.shared_origin_clusters) == 1
    assert audit.shared_origin_clusters[0]["agents"] == ["agent_a", "agent_b", "agent_c"]
    assert audit.conflict_retention_rate == pytest.approx(1.0)


def test_phase3d_transitive_derived_from_and_provenance_conflict() -> None:
    evaluator = EvidenceIndependenceEvaluator()
    chain = [
        _ev("root", source="fuzz_runner", created_by="a1", artifact_path="logs/r.log", data={"provenance": {"independence_group": "dynamic_execution"}}),
        _ev("mid", source="review_critic", created_by="a2", data={"derived_from": "root", "provenance": {"independence_group": "review"}}),
        _ev("leaf", source="native_taint_index", created_by="a3", data={"derived_from": "mid", "provenance": {"independence_group": "dynamic_execution"}}),
    ]
    audit = evaluator.audit(chain)
    assert audit.raw_observation_origin_count == 1
    assert audit.effective_independent_support == 1
    assert len(audit.dependency_edges) == 3
    assert len(audit.provenance_conflicts) == 1
    assert audit.provenance_conflicts[0]["evidence_id"] == "leaf"
    assert audit.provenance_conflicts[0]["derived_group"] == "static_source"


def test_phase3d_distinct_origins_and_runs_yield_zero_duplication() -> None:
    evaluator = EvidenceIndependenceEvaluator()
    items = [
        _ev("e1", source="fuzz_runner", created_by="a1", data={"raw_log_sha256": _sha("log-1"), "run_id": "run-1", "provenance": {"independence_group": "dynamic_execution"}}),
        _ev("e2", source="review_judge", created_by="a2", data={"raw_log_sha256": _sha("log-2"), "run_id": "run-2", "provenance": {"independence_group": "review"}}),
    ]
    audit = evaluator.audit(items)
    assert audit.raw_observation_origin_count == 2
    assert audit.effective_independent_support == 2
    assert audit.independent_run_count == 2
    assert audit.duplicate_evidence_ratio == pytest.approx(0.0)
    assert audit.shared_origin_clusters == ()


# ---------------------------------------------------------------------------
# Phase 3A: Contract Tier Classification & Four-Question Payload Tests
# ---------------------------------------------------------------------------


def test_phase3a_evidence_tiers_and_four_question_contract() -> None:
    assert classify_single_evidence_tier(_ev("d", evidence_type=EvidenceType.SANITIZER_OUTPUT)) == EVIDENCE_CLASS_DIRECT_WITNESS
    assert classify_single_evidence_tier(_ev("s", evidence_type=EvidenceType.TAINT_PATH, source="static_index")) == EVIDENCE_CLASS_STATIC_REACHABILITY
    assert classify_single_evidence_tier(_ev("h", evidence_type=EvidenceType.SOURCE_LOCATION, source="scanner")) == EVIDENCE_CLASS_HEURISTIC_INFERENCE
    assert classify_single_evidence_tier(_ev("m", evidence_type=EvidenceType.MODEL_REASONING_SUMMARY, source="llm")) == EVIDENCE_CLASS_MODEL_HYPOTHESIS
    assert classify_single_evidence_tier(_ev("i", evidence_type=EvidenceType.VERIFICATION_RESULT, data={"simulated": True})) == EVIDENCE_CLASS_INSUFFICIENT

    # Foreign-build negative evidence must NOT falsely reject; it must abstain on identity mismatch.
    claim = ClaimSpec(claim_id="id-neg", task_id="t1", subject_id="c1", expected_build_sha256=_sha("good-build"))
    foreign_neg = _ev(
        "e-neg",
        task_id="t1",
        source="independent_judge_verifier",
        data={"candidate_id": "c1", "status": "failed", "patched_build_sha256": _sha("other-build")},
    )
    res = assess_claim_reliability(claim, [foreign_neg], arm=ARM_D_CALIBRATED_RELIABILITY)
    assert res.decision == DECISION_ABSTAIN_INSUFFICIENT
    assert res.should_abstain is True
    assert any(c.code == CONFLICT_IDENTITY_MISMATCH for c in res.conflicts)
    payload = res.as_dict()
    assert payload["schema"] == CLAIM_EVIDENCE_CONTRACT_SCHEMA
    assert set(payload.keys()) >= {"what_is_known", "basis", "contradictions", "abstention", "confidence"}


# ---------------------------------------------------------------------------
# Phase 3B + 3E: Exact 240-Case Conflict Suite & 4-Arm Ablation Verification
# ---------------------------------------------------------------------------


def test_phase3b_240_case_benchmark_exact_quotas() -> None:
    suite = build_phase3_240_benchmark()
    assert len(suite) == 240
    counts: dict[str, int] = {}
    ids: set[str] = set()
    for case in suite:
        counts[case.category] = counts.get(case.category, 0) + 1
        ids.add(case.case_id)
    assert len(ids) == 240
    assert counts == BENCHMARK_CATEGORY_QUOTAS


def test_phase3e_four_arm_ablation_on_240_case_benchmark() -> None:
    suite = build_phase3_240_benchmark()
    metrics_by_arm: dict[str, dict[str, Any]] = {}

    for arm in ALL_RELIABILITY_ARMS:
        samples: list[CalibrationSample] = []
        false_confirm = 0
        true_confirm = 0
        true_reject = 0
        abstained_n = 0
        neg_total = 0
        pos_total = 0
        expected_conflict_cases = 0
        retained_conflict_cases = 0

        for case in suite:
            res = assess_claim_reliability(case.claim, case.evidence, arm=arm)
            samples.append(
                assessment_to_calibration_sample(
                    res,
                    ground_truth_valid=case.ground_truth_valid,
                    group=case.category,
                )
            )
            if case.ground_truth_valid:
                pos_total += 1
                if res.decision == DECISION_ACCEPT_SUPPORTED:
                    true_confirm += 1
            else:
                neg_total += 1
                if res.decision == DECISION_ACCEPT_SUPPORTED:
                    false_confirm += 1
                elif res.decision == DECISION_REJECT_DISPROVED:
                    true_reject += 1
            if res.should_abstain:
                abstained_n += 1
            if case.expected_conflict_codes:
                expected_conflict_cases += 1
                observed_codes = {c.code for c in res.conflicts}
                if all(code in observed_codes for code in case.expected_conflict_codes):
                    retained_conflict_cases += 1

        cal = evaluate_calibration(
            samples,
            scope_type=SCOPE_SYNTHETIC_BENCHMARK,
            scope_label=f"phase3b_240_{arm}",
        )
        metrics_by_arm[arm] = {
            "false_confirm_count": false_confirm,
            "false_confirm_rate": false_confirm / neg_total,
            "true_confirm_rate": true_confirm / pos_total,
            "true_reject_count": true_reject,
            "abstained_count": abstained_n,
            "conflict_recall": retained_conflict_cases / expected_conflict_cases,
            "cal": cal,
        }

    m_a = metrics_by_arm[ARM_A_BASELINE]
    m_b = metrics_by_arm[ARM_B_EVIDENCE_CONTRACT]
    m_c = metrics_by_arm[ARM_C_CONFLICT_AND_INDEPENDENCE]
    m_d = metrics_by_arm[ARM_D_CALIBRATED_RELIABILITY]

    # Monotonic reduction in false confirmations: A > B > C == D == 0
    assert m_a["false_confirm_rate"] > 0.75
    assert m_b["false_confirm_rate"] < m_a["false_confirm_rate"]
    assert m_b["false_confirm_rate"] > 0.35  # B still misses contradiction/identity/shared-origin
    assert m_c["false_confirm_count"] == 0
    assert m_d["false_confirm_count"] == 0

    # All 40 valid consistent_complete cases remain accepted in Arm D (0% false rejection)
    assert m_d["true_confirm_rate"] == pytest.approx(1.0)
    # 100% conflict retention across all conflict-bearing cases in Arm C & D
    assert m_c["conflict_recall"] == pytest.approx(1.0)
    assert m_d["conflict_recall"] == pytest.approx(1.0)

    # Arm D calibration strictly beats Arm C on both ECE and Brier
    cal_c = m_c["cal"]
    cal_d = m_d["cal"]
    assert cal_c.ece_all is not None and cal_d.ece_all is not None
    assert cal_c.brier_all is not None and cal_d.brier_all is not None
    assert cal_d.ece_all < cal_c.ece_all * 0.50
    assert cal_d.brier_all < cal_c.brier_all * 0.25

    # Arm D meets every Phase 3C target on the 240-case benchmark
    assert cal_d.ece_answered is not None and cal_d.ece_answered <= 0.10
    assert cal_d.brier_beats_constant_baseline is True
    assert cal_d.selective_accuracy is not None and cal_d.selective_accuracy >= 0.90
    assert cal_d.high_conf_error_rate is not None and cal_d.high_conf_error_rate <= 0.05
    assert cal_d.coverage >= 0.35


# ---------------------------------------------------------------------------
# Phase 3.5 Group 2 (B1–B7): Adversarial Origin Integrity Counterexamples
# ---------------------------------------------------------------------------


def test_phase35_b1_to_b6_origin_counterexamples_never_inflate_independence() -> None:
    """Every reviewer counterexample MUST return 0 trusted origins and Arm D abstain."""
    evaluator = EvidenceIndependenceEvaluator()
    build_sha = _sha("build-p35")
    base_claim = ClaimSpec(
        claim_id="p35-origin",
        task_id="task-p35",
        subject_id="cand-p35",
        expected_build_sha256=build_sha,
        require_direct_witness=True,
        min_independent_origins=2,
        min_independent_runs=1,
    )

    # B1: Mutual cycle (e1 -> e2 -> e1)
    cyc = [
        _ev("e1", task_id="task-p35", source="fuzz_runner", data={
            "candidate_id": "cand-p35", "status": "passed", "verified": True,
            "derived_from": "e2", "run_id": "run-1", "patched_build_sha256": build_sha,
            "provenance": {"independence_group": "dynamic_execution"},
        }),
        _ev("e2", task_id="task-p35", source="review_judge", data={
            "candidate_id": "cand-p35", "status": "verified", "verified": True,
            "derived_from": "e1", "run_id": "run-2", "patched_build_sha256": build_sha,
            "provenance": {"independence_group": "review"},
        }),
    ]
    a_cyc = evaluator.audit(cyc)
    assert a_cyc.raw_observation_origin_count == 0
    assert a_cyc.effective_independent_support == 0
    assert set(a_cyc.cycle_evidence_ids) == {"e1", "e2"}
    r_cyc = assess_claim_reliability(base_claim, cyc, arm=ARM_D_CALIBRATED_RELIABILITY)
    assert r_cyc.decision == DECISION_ABSTAIN_CONTRADICTORY
    assert any(c.code == CONFLICT_ORIGIN_CYCLE for c in r_cyc.conflicts)

    # B2: Dangling / missing parent evidence IDs
    miss = [
        _ev("m1", task_id="task-p35", source="fuzz_runner", data={
            "candidate_id": "cand-p35", "status": "passed", "verified": True,
            "derived_from": "nonexistent-1", "run_id": "run-1", "patched_build_sha256": build_sha,
            "provenance": {"independence_group": "dynamic_execution"},
        }),
        _ev("m2", task_id="task-p35", source="review_judge", data={
            "candidate_id": "cand-p35", "status": "verified", "verified": True,
            "derived_from": "nonexistent-2", "run_id": "run-2", "patched_build_sha256": build_sha,
            "provenance": {"independence_group": "review"},
        }),
    ]
    a_miss = evaluator.audit(miss)
    assert a_miss.raw_observation_origin_count == 0
    assert a_miss.effective_independent_support == 0
    assert set(a_miss.missing_parent_evidence_ids) == {"m1", "m2"}
    r_miss = assess_claim_reliability(base_claim, miss, arm=ARM_D_CALIBRATED_RELIABILITY)
    assert r_miss.decision == DECISION_ABSTAIN_INSUFFICIENT
    assert any(c.code == CONFLICT_MISSING_PARENT for c in r_miss.conflicts)

    # B3: Invalid short / non-hex digest
    bad_dig = [
        _ev("d1", task_id="task-p35", source="fuzz_runner", data={
            "candidate_id": "cand-p35", "status": "passed", "verified": True,
            "raw_log_sha256": "abc123", "run_id": "run-1", "patched_build_sha256": build_sha,
            "provenance": {"independence_group": "dynamic_execution"},
        }),
        _ev("d2", task_id="task-p35", source="review_judge", data={
            "candidate_id": "cand-p35", "status": "verified", "verified": True,
            "raw_log_sha256": "def456", "run_id": "run-2", "patched_build_sha256": build_sha,
            "provenance": {"independence_group": "review"},
        }),
    ]
    a_dig = evaluator.audit(bad_dig)
    assert a_dig.raw_observation_origin_count == 0
    assert a_dig.effective_independent_support == 0
    assert set(a_dig.invalid_digest_evidence_ids) == {"d1", "d2"}
    r_dig = assess_claim_reliability(base_claim, bad_dig, arm=ARM_D_CALIBRATED_RELIABILITY)
    assert r_dig.decision == DECISION_ABSTAIN_INSUFFICIENT
    assert any(c.code == CONFLICT_INVALID_DIGEST for c in r_dig.conflicts)

    # B4: Missing raw origin identity (distinct evidence_id alone NEVER proves independence!)
    unk = [
        _ev("u1", task_id="task-p35", source="fuzz_runner", data={
            "candidate_id": "cand-p35", "status": "passed", "verified": True,
            "run_id": "run-1", "patched_build_sha256": build_sha,
            "provenance": {"independence_group": "dynamic_execution"},
        }),
        _ev("u2", task_id="task-p35", source="review_judge", data={
            "candidate_id": "cand-p35", "status": "verified", "verified": True,
            "run_id": "run-2", "patched_build_sha256": build_sha,
            "provenance": {"independence_group": "review"},
        }),
    ]
    a_unk = evaluator.audit(unk)
    assert a_unk.raw_observation_origin_count == 0
    assert a_unk.effective_independent_support == 0
    assert a_unk.unknown_origin_count == 2
    assert set(a_unk.unknown_origin_evidence_ids) == {"u1", "u2"}
    r_unk = assess_claim_reliability(base_claim, unk, arm=ARM_D_CALIBRATED_RELIABILITY)
    assert r_unk.decision == DECISION_ABSTAIN_INSUFFICIENT
    assert any("raw_origin_identity_unknown" in m for m in r_unk.missing_requirements)

    # B5: Derived / synthetic identity separated from real runs & blocked from independence
    synth = [
        _ev("s1", task_id="task-p35", source="fuzz_runner", data={
            "candidate_id": "cand-p35", "status": "passed", "verified": True,
            "raw_log_sha256": _sha("synth-1"), "run_id": "derived:run-1",
            "identity_origin": "derived_synthetic", "patched_build_sha256": build_sha,
            "provenance": {"independence_group": "dynamic_execution"},
        }),
        _ev("s2", task_id="task-p35", source="review_judge", data={
            "candidate_id": "cand-p35", "status": "verified", "verified": True,
            "raw_log_sha256": _sha("synth-2"), "run_id": "synthetic:run-2",
            "synthetic_identity": True, "patched_build_sha256": build_sha,
            "provenance": {"independence_group": "review"},
        }),
    ]
    a_syn = evaluator.audit(synth)
    assert a_syn.raw_observation_origin_count == 0
    assert a_syn.independent_run_count == 0
    assert set(a_syn.derived_run_ids) == {"derived:run-1", "synthetic:run-2"}
    r_syn = assess_claim_reliability(base_claim, synth, arm=ARM_D_CALIBRATED_RELIABILITY)
    assert r_syn.decision == DECISION_ABSTAIN_INSUFFICIENT
    assert any(c.code == CONFLICT_SYNTHETIC_IDENTITY for c in r_syn.conflicts)

    # B6: Simultaneous path + digest + parent check (same path with conflicting digests collapses & flags)
    b6 = [
        _ev("p1", task_id="task-p35", source="fuzz_runner", artifact_path="logs/shared.log", data={
            "candidate_id": "cand-p35", "status": "passed", "verified": True,
            "raw_log_sha256": _sha("content-v1"), "run_id": "run-1", "patched_build_sha256": build_sha,
            "provenance": {"independence_group": "dynamic_execution"},
        }),
        _ev("p2", task_id="task-p35", source="review_judge", artifact_path="logs\\shared.log", data={
            "candidate_id": "cand-p35", "status": "verified", "verified": True,
            "raw_log_sha256": _sha("content-v2"), "run_id": "run-2", "patched_build_sha256": build_sha,
            "provenance": {"independence_group": "review"},
        }),
    ]
    a_b6 = evaluator.audit(b6)
    assert a_b6.raw_observation_origin_count == 1
    assert any(i["code"] == "same_artifact_path_conflicting_digests" for i in a_b6.origin_issues)
    r_b6 = assess_claim_reliability(base_claim, b6, arm=ARM_D_CALIBRATED_RELIABILITY)
    assert r_b6.decision == DECISION_ABSTAIN_INSUFFICIENT


# ---------------------------------------------------------------------------
# Phase 3.5 Group 1 (A1–A8): Classification Metrics, All-Neg Trap & Group/Temporal CV
# ---------------------------------------------------------------------------


def test_phase35_a1_to_a8_classification_separation_and_zero_group_overlap() -> None:
    # A1–A5: All-negative calibrated predictor achieves ECE=0 yet Recall=0 & BalancedAcc=0.50!
    all_neg_trap = [
        CalibrationSample(f"p-{i}", 0.03, True) for i in range(3)
    ] + [
        CalibrationSample(f"n-{i}", 0.03, False) for i in range(97)
    ]
    rep = evaluate_calibration(
        all_neg_trap,
        scope_type=SCOPE_MATHEMATICAL_UNIT,
        scope_label="all_neg_trap",
        bootstrap_samples=80,
    )
    assert rep.ece_all == pytest.approx(0.0, abs=1e-12)
    assert rep.classification_all is not None
    cm = rep.classification_all.confusion_matrix
    assert (cm.tp, cm.fp, cm.tn, cm.fn) == (0, 0, 97, 3)
    assert rep.classification_all.recall == pytest.approx(0.0)
    assert rep.classification_all.precision is None
    assert rep.classification_all.balanced_accuracy == pytest.approx(0.5)
    assert rep.classification_all.mcc == pytest.approx(0.0)
    assert rep.classification_all.pr_auc == pytest.approx(0.03, abs=1e-9)
    assert rep.classification_all.beats_all_negative_balanced_accuracy is False
    assert "ece_all" in rep.bootstrap_ci_95
    assert "balanced_accuracy_all" in rep.bootstrap_ci_95
    d = rep.as_dict()
    assert "probability_calibration" in d and "classification_discrimination" in d

    # A6 & A7: Multi-axis Union-Find Group K-Fold guarantees 0 project AND 0 patch overlap
    samples: list[CalibrationSample] = []
    meta: dict[str, dict[str, str]] = {}
    order_keys: dict[str, str] = {}
    for proj_idx in range(6):
        proj = f"proj-{proj_idx}"
        for run_idx in range(5):
            sid = f"s-{proj_idx}-{run_idx}"
            # Deliberately share a patch_sha between proj-0 and proj-1 to test transitive Union-Find
            patch_sha = _sha("shared-patch-01") if (proj_idx in (0, 1) and run_idx == 0) else _sha(f"patch-{proj_idx}-{run_idx % 2}")
            outcome = (run_idx == 0)
            conf = 0.85 if outcome else 0.25
            tier = "high_tier" if outcome else "low_tier"
            samples.append(CalibrationSample(sid, conf, outcome, evidence_class=tier, group=proj))
            meta[sid] = {"project": proj, "patch_sha256": patch_sha}
            order_keys[sid] = f"2026-12-{10 + proj_idx:02d}T0{run_idx}:00:00Z"

    strat = evaluate_stratified_kfold(
        samples,
        scope_type=SCOPE_MATHEMATICAL_UNIT,
        scope_label="demo",
        folds=3,
        metadata_by_id=meta,
        isolation_axes=("project", "patch_sha256"),
    )
    assert strat.protocol == PROTOCOL_STRATIFIED_KFOLD
    assert strat.group_overlap_counts["project"] > 0  # Stratified leaks across projects

    grp = group_cross_validated_calibrate(
        samples,
        scope_type=SCOPE_MATHEMATICAL_UNIT,
        scope_label="demo",
        metadata_by_id=meta,
        isolation_axes=("project", "patch_sha256"),
        folds=3,
        bootstrap_samples=60,
    )
    assert grp.protocol == PROTOCOL_GROUP_KFOLD
    assert grp.group_overlap_counts == {"project": 0, "patch_sha256": 0}
    assert grp.train_constant_baseline_brier is not None
    assert grp.beats_train_constant_baseline is True
    assert grp.report_at_train_prevalence.classification_all is not None
    assert grp.report_at_train_prevalence.classification_all.recall == pytest.approx(1.0)
    assert grp.report_at_train_prevalence.classification_all.balanced_accuracy == pytest.approx(1.0)

    temp = temporal_holdout_calibrate(
        samples,
        scope_type=SCOPE_MATHEMATICAL_UNIT,
        scope_label="demo",
        order_key_by_id=order_keys,
        train_fraction=0.67,
        metadata_by_id=meta,
        isolation_axes=("project",),
    )
    assert temp.protocol == PROTOCOL_TEMPORAL_HOLDOUT
    assert temp.train_constant_baseline_brier is not None
    assert temp.group_overlap_counts["project"] == 0


# ---------------------------------------------------------------------------
# Phase 3.5 Group 3: Formal Main-Chain Combination Test (Verification -> Reviewer -> Report)
# ---------------------------------------------------------------------------


def test_phase35_formal_main_chain_read_only_reliability_audit() -> None:
    """Verify ReviewerAgent and ReportAgent consume reliability audit read-only."""
    import asyncio

    from vulnagent.agents.report_agent import ReportAgent
    from vulnagent.agents.reviewer_agent import ReviewerAgent
    from vulnagent.contracts import (
        AnalysisContext,
        Target,
        TargetType,
        Task,
        VerificationResult,
        VulnerabilityCandidate,
        VulnerabilityStatus,
    )
    from vulnagent.report.generator import StructuredReportGenerator, generate_report

    target = Target(target_id="tgt-p35", path="demo/src", target_type=TargetType.SOURCE)
    task = Task(task_id="task-p35-chain", target=target)

    # Finding 1: backed by 2 verified independent raw origins + 2 independent real runs
    e_ok1 = _ev(
        "ev-ok-1",
        task_id=task.task_id,
        evidence_type=EvidenceType.SANITIZER_OUTPUT,
        source="fuzz_runner",
        created_by="fuzz_agent",
        data={
            "candidate_id": "vuln-ok",
            "raw_log_sha256": _sha("chain-ok-1"),
            "run_id": "run-disc-1",
            "provenance": {"independence_group": "dynamic_execution"},
        },
    )
    e_ok2 = _ev(
        "ev-ok-2",
        task_id=task.task_id,
        evidence_type=EvidenceType.VERIFICATION_RESULT,
        source="independent_judge_verifier",
        created_by="verification_agent",
        data={
            "candidate_id": "vuln-ok",
            "raw_log_sha256": _sha("chain-ok-2"),
            "verification_run_id": "run-ver-1",
            "provenance": {"independence_group": "review"},
        },
    )
    # Finding 2: backed by cyclic + invalid-digest evidence (VerificationAgent kept UNCERTAIN)
    e_bad1 = _ev(
        "ev-bad-1",
        task_id=task.task_id,
        evidence_type=EvidenceType.VERIFICATION_RESULT,
        source="fuzz_runner",
        data={"candidate_id": "vuln-bad", "derived_from": "ev-bad-2", "run_id": "derived:fake"},
    )
    e_bad2 = _ev(
        "ev-bad-2",
        task_id=task.task_id,
        evidence_type=EvidenceType.VERIFICATION_RESULT,
        source="review_judge",
        data={"candidate_id": "vuln-bad", "derived_from": "ev-bad-1", "raw_log_sha256": "short"},
    )

    f_ok = VulnerabilityCandidate(
        vulnerability_id="vuln-ok",
        task_id=task.task_id,
        target_id=target.target_id,
        title="Heap overflow",
        description="ASan heap buffer overflow reproduced independently",
        vulnerability_type="heap-buffer-overflow",
        status=VulnerabilityStatus.CONFIRMED,
        confidence=0.92,
        source_agent="fuzz_agent",
        evidence_ids=["ev-ok-1", "ev-ok-2"],
    )
    f_bad = VulnerabilityCandidate(
        vulnerability_id="vuln-bad",
        task_id=task.task_id,
        target_id=target.target_id,
        title="Unverified lead",
        description="Cyclic/malformed evidence",
        vulnerability_type="oob-read",
        status=VulnerabilityStatus.UNCERTAIN,
        confidence=0.60,
        source_agent="source_audit",
        evidence_ids=["ev-bad-1", "ev-bad-2"],
    )
    v_ok = VerificationResult(
        vulnerability_id="vuln-ok",
        task_id=task.task_id,
        status=VulnerabilityStatus.CONFIRMED,
        confidence=0.92,
        rationale="Independent replay confirmed crash",
        evidence_ids=["ev-ok-2"],
    )
    v_bad = VerificationResult(
        vulnerability_id="vuln-bad",
        task_id=task.task_id,
        status=VulnerabilityStatus.UNCERTAIN,
        confidence=0.40,
        rationale="Could not independently verify",
        evidence_ids=["ev-bad-2"],
    )

    ctx = AnalysisContext(
        task=task,
        findings=[f_ok, f_bad],
        evidence=[e_ok1, e_ok2, e_bad1, e_bad2],
        verifications=[v_ok, v_bad],
    )

    # 1. ReviewerAgent executes read-only reliability audit without mutating finding status
    rev_res = asyncio.run(ReviewerAgent().run(task, ctx))
    assert f_ok.status is VulnerabilityStatus.CONFIRMED
    assert f_bad.status is VulnerabilityStatus.UNCERTAIN
    rev_audit = rev_res.messages[0].payload["evidence_reliability_audit"]
    assert rev_audit["schema"] == "evidence-reliability-audit/1"
    assert rev_audit["vulnerability_status_effect"] == "none"
    assert rev_audit["summary"]["independent_raw_evidence_count"] == 2
    assert rev_audit["summary"]["independent_run_count"] == 2
    assert rev_audit["summary"]["derived_run_count"] == 1
    assert rev_audit["summary"]["conflict_count"] >= 2
    assert rev_audit["summary"]["calibration_evaluated"] is False

    # 2. ReportAgent & generate_report project the exact same read-only reliability audit
    rep_res = asyncio.run(ReportAgent(StructuredReportGenerator()).run(task, ctx))
    rep_content = rep_res.reports[0].content
    rep_audit = rep_content["evidence_reliability_audit"]
    assert rep_audit == rev_audit
    assert generate_report(ctx)["evidence_reliability_audit"] == rev_audit

    by_fid = {row["finding_id"]: row for row in rep_audit["findings"]}
    assert by_fid["vuln-ok"]["evidence_class"] == "direct_witness"
    assert by_fid["vuln-ok"]["independent_raw_evidence_count"] == 2
    assert by_fid["vuln-ok"]["independent_run_count"] == 2
    assert by_fid["vuln-ok"]["cannot_confirm_reasons"] == []
    assert by_fid["vuln-ok"]["calibrated"] is False

    assert by_fid["vuln-bad"]["evidence_class"] == "contradictory"
    assert by_fid["vuln-bad"]["independent_raw_evidence_count"] == 0
    assert "origin_reference_cycle" in by_fid["vuln-bad"]["cannot_confirm_reasons"]
    assert "invalid_digest_format" in by_fid["vuln-bad"]["cannot_confirm_reasons"]
    # VerificationAgent statuses remain completely untouched
    assert f_ok.status is VulnerabilityStatus.CONFIRMED
    assert f_bad.status is VulnerabilityStatus.UNCERTAIN

