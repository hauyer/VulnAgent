"""Structured, evidence-first report generation."""

from __future__ import annotations

import math
import re
from datetime import datetime, timezone
from typing import Any

from vulnagent.contracts import (
    AnalysisContext,
    CourseTaskExecutionResult,
    Evidence,
    EvidenceType,
    ReportRequest,
    ReportResult,
    TASK_ORIGIN_LLM_VULNERABILITY,
    VerificationResult,
    VulnerabilityCandidate,
    VulnerabilityStatus,
)
from vulnagent.cases.case_pack import build_case_pack_from_context
from vulnagent.utils.collaboration import collaboration_summary
from vulnagent.utils.evidence_reliability_audit import audit_task_evidence_reliability
from vulnagent.utils.patch_review import execution_binding_matches
from vulnagent.report.patch_certificates import project_certificates
from vulnagent.cases.mock_policy import is_mock_profile
from vulnagent.evidence.graph import build_evidence_graph
from vulnagent.report.remediation import DISCLAIMER, guidance_for, normalize_cwe, remediation_priority
from vulnagent.report.severity import SEVERITY_ORDER, severity_cn, severity_label, severity_label_from_rank, severity_rank

TOP_RISKS_LIMIT = 5
COMPLIANCE_NOTICE = "仅用于安全审计与防御研究，仅限教学实验使用"
_FINAL_STATUSES = ("confirmed", "verifying")

# Deterministic Chinese note per effective finding status (VerificationResult wins).
_REASONING_NOTES = {
    "confirmed": "该发现已由独立验证确认。",
    "rejected": "该发现已被独立验证排除（判定为误报）。",
    "uncertain": "该发现验证结果不确定，仍需人工复核。",
    "verifying": "该发现正在验证流程中，尚未给出结论。",
    "candidate": "该发现尚未经过独立验证，不能作为确认结论。",
}
_UNVERIFIED_NOTE = "该发现尚未经过独立验证，不能作为确认结论。"

#: Report-level effective status for a finding without an independent
#: ``VerificationResult``.  It is deliberately NOT one of ``VulnerabilityStatus``:
#: the discovery side may have stamped ``candidate``/``confirmed``, but the report
#: must never present that as an verification outcome.
UNVERIFIED_STATUS = "unverified"


def generate_report(context: AnalysisContext | ReportRequest) -> dict[str, Any]:
    """Rebuild the structured report from formal facts.

    Accepts either a live ``AnalysisContext`` (compatibility helper) or an
    already-assembled ``ReportRequest`` (what ``ReportGenerator`` receives);
    both must project the SAME facts rather than crash on the wrong shape.
    """
    if isinstance(context, ReportRequest):
        return _build_content(context)
    return _build_content(ReportRequest(
        task=context.task,
        collaboration=collaboration_summary(context),
        findings=context.findings,
        evidence=context.evidence,
        verifications=context.verifications,
    ))


def finalize_reports_for_terminal(context: AnalysisContext) -> None:
    """Stage-D: re-render every embedded report against the now-terminal
    ``AnalysisContext`` IN PLACE.

    This is the single fact source the Orchestrator calls after freezing the
    task terminal state (COMPLETED / FAILED).  Rebuilding the content from the
    same formal ``task``/``findings``/``evidence``/``verifications`` guarantees
    the embedded ``task`` snapshot, ``risk_summary`` and ``conclusion`` match
    the terminal task state -- a failed or aborted task can no longer keep
    showing a stale "analysis completed" word.

    The Orchestrator cannot import this module directly (core must not depend
    on report), so it receives this callable as an injected port.
    """
    if not context.reports:
        return
    content = generate_report(context)
    for report in context.reports:
        # Replace the whole content projection rather than patching one field,
        # so task/risk_summary/conclusion/statistics are all recomputed together.
        report.content.clear()
        report.content.update(content)


class StructuredReportGenerator:
    """Generate a structured report without reading capability internals.

    The class name remains for composition-root compatibility during V0.2; its
    output is deliberately driven by the public, structured request rather than
    a synthesized LLM narrative.
    """

    async def generate(self, request: ReportRequest) -> ReportResult:
        content = _build_content(request)
        input_mode = (
            "mock"
            if request.findings and all(item.metadata.get("mock") for item in request.findings)
            else "real"
        )
        return ReportResult(
            task_id=request.task.task_id,
            content=content,
            artifact_uri=f"memory://reports/{request.task.task_id}",
            metadata={
                "generator": "structured",
                "version": "v0.4",
                "input_mode": input_mode,
            },
        )


# Backward-compatible alias: V0.1-era callers and in-repo tests import the
# previous name. The class was renamed as part of the V0.2 structured-report
# work; both names must keep resolving to the same generator.
MockReportGenerator = StructuredReportGenerator


def _build_content(request: ReportRequest) -> dict[str, Any]:
    evidence_by_id = {item.evidence_id: item for item in request.evidence}
    # AUD-06: ``request.verifications`` is an append-only history.  Keeping the
    # last entry per finding is what makes a CONFIRMED -> UNCERTAIN re-verification
    # visible; the earlier verdicts are preserved in ``superseded_by`` instead of
    # silently overwriting them (a dict comprehension used to drop them).
    verifications_by_finding: dict[str, VerificationResult] = {}
    superseded_by_finding: dict[str, list[dict[str, Any]]] = {}
    for index, item in enumerate(request.verifications):
        previous = verifications_by_finding.get(item.vulnerability_id)
        if previous is not None:
            superseded_by_finding.setdefault(item.vulnerability_id, []).append({
                "status": previous.status.value,
                "confidence": previous.confidence,
                "rationale": previous.rationale,
                "evidence_ids": list(previous.evidence_ids),
                # Position in the append-only request list, so a reader can tell
                # which verdict came first.
                "verification_index": index - 1,
            })
        verifications_by_finding[item.vulnerability_id] = item

    missing_evidence_ids: set[str] = set()
    findings: list[dict[str, Any]] = []
    validated_case_pack_count = 0
    # AUD-10: the source run's profile is the authority for "is this mock".
    # A task created before this key existed falls back to the legacy
    # findings-only probe so historical reports keep their exact meaning.
    task_metadata = request.task.metadata or {}
    execution_profile = str(task_metadata.get("execution_profile", "") or "")
    if "execution_profile" in task_metadata:
        mock_projection = is_mock_profile(execution_profile)
    else:
        mock_projection = bool(request.findings) and all(
            item.metadata.get("mock") for item in request.findings
        )

    reliability_audit = audit_task_evidence_reliability(
        task=request.task,
        findings=request.findings,
        evidence=request.evidence,
        verifications=request.verifications,
    )
    reliability_by_finding = {
        row["finding_id"]: row for row in reliability_audit.get("findings") or ()
    }
    severity_by_finding: dict[str, int] = {}
    effective_status_by_finding: dict[str, str] = {}

    for finding in request.findings:
        verification = verifications_by_finding.get(finding.vulnerability_id)
        related_ids = set(finding.evidence_ids)
        if verification is not None:
            related_ids.update(verification.evidence_ids)
        missing_evidence_ids.update(evidence_id for evidence_id in related_ids if evidence_id not in evidence_by_id)
        related_evidence = [
            evidence_by_id[i] for i in sorted(related_ids) if i in evidence_by_id
        ]

        effective_status = _effective_status(finding, verification)
        rank = severity_rank(_authoritative_severity(finding, verification))

        severity_by_finding[finding.vulnerability_id] = rank
        effective_status_by_finding[finding.vulnerability_id] = effective_status

        findings.append({
            "finding": finding.model_dump(mode="json"),
            "verification": verification.model_dump(mode="json") if verification else None,
            "evidence": [item.model_dump(mode="json") for item in related_evidence],
            # Phase 3.5: read-only per-finding evidence reliability audit
            # (never mutates VerificationAgent's authoritative status).
            "reliability_audit": reliability_by_finding.get(finding.vulnerability_id),
            # Discovery-side severity: a RAW SUGGESTION only.  The authoritative
            # grade used for ordering/stats/overview is the verification-bound
            # severity_assessment projected below.  G4: label the discovery
            # tag as "未核定" so the JSON consumer knows it is not the verified
            # grade.
            "severity": {**_severity_block(finding.severity),
                         "authority": "discovery_suggestion",
                         "verified": False,
                         "label_unverified": "未核定"},
            # R7 / Stage-D: project the evidence-based severity assessment sealed
            # by the verification boundary.  This is the ONLY authority for
            # report ordering, statistics and overview; never re-grade from
            # title/CWE here.
            "severity_assessment": _severity_assessment_block(finding, verification),
            # AUD-06: where the displayed status comes from.  ``discovery`` means
            # "no independent VerificationResult exists" and the status shown is
            # ``unverified``; it never promotes the discovery-side status.
            "status_authority": _status_authority(verification),
            # Older verdicts of the same finding, newest-first preserved order.
            "superseded_by": list(superseded_by_finding.get(finding.vulnerability_id, [])),

            # R7: per-finding case-pack integrity built from formal context.
            "case_pack": _case_pack_block(finding, verification, related_evidence, request.task),
            "reasoning": _reasoning_block(finding, verification, effective_status, evidence_by_id),
            # The public finding status stays conservative; this separate
            # projection exposes the independent reproduction, root-cause,
            # fix, novelty and course-judge dimensions without collapsing
            # "unknown because replay was unavailable" into "not reproduced".
            "verification_assessment": _verification_assessment_block(
                finding, verification,
            ),
            "remediation": _remediation_block(finding, effective_status, rank),
        })
        pack_block = findings[-1]["case_pack"]
        llm_probe = finding.producer == TASK_ORIGIN_LLM_VULNERABILITY
        if llm_probe:
            # AUD-02 hard point A: a scanner finding is a model-behaviour
            # probe, never a course case on its own. The label travels with
            # the finding so every projection (JSON/HTML/PDF) says so.
            findings[-1]["authority"] = "llm_probe"
        # P1: only a pack that (a) cleared the strong validate_case_pack_or_raise
        # gate AND (b) is structurally complete counts here.  The old counter
        # merely inspected metadata strings and never ran the validator.
        if pack_block.get("validated") and pack_block.get("complete"):
            if llm_probe:
                # A rule-layer CONFIRMED is the model repeating the prompt;
                # only the replay boundary's dual-sided evidence (fault
                # reproduced AND fix validated) may promote it into the count.
                assessment = findings[-1]["verification_assessment"]
                if (
                    assessment.get("fault_reproduced") is True
                    and assessment.get("fix_validated") is True
                ):
                    validated_case_pack_count += 1
            else:
                validated_case_pack_count += 1

    # AUD-06: ``unverified`` is a report-level bucket, not a VulnerabilityStatus.
    statuses = {status.value: 0 for status in VulnerabilityStatus}
    statuses[UNVERIFIED_STATUS] = 0


    for finding in request.findings:
        verification = verifications_by_finding.get(
            finding.vulnerability_id
        )
        effective_status = _effective_status(
            finding,
            verification
        )
        statuses[effective_status] += 1

    model_info, model_info_incomplete = _build_model_info(
        request.task, request.evidence,
    )

    content: dict[str, Any] = {
        "compliance_notice": COMPLIANCE_NOTICE,
        "task": request.task.model_dump(mode="json"),
        "summary": {
            "finding_count": len(request.findings),
            "evidence_count": len(request.evidence),
            # AUD-06: deduplicated per finding.  ``verification_entry_count``
            # keeps the raw append-only history size so nothing is hidden.
            "verification_count": len(verifications_by_finding),
            "verification_entry_count": len(request.verifications),
            "superseded_verification_count": sum(
                len(items) for items in superseded_by_finding.values()
            ),
            "findings_by_status": statuses,
            "findings_by_severity": _build_severity_distribution(
                request.findings, verifications_by_finding,
            ),
            "severity_ordered_finding_ids": _build_severity_ordered_ids(
                request.findings, verifications_by_finding,
            ),
            # R7: independent root causes (multi-dimensional dedup, not stack hash)
            # and how many per-finding case packs cleared the integrity gate.
            "independent_root_cause_count": _independent_root_cause_count(request.findings),
            "case_pack_complete_count": validated_case_pack_count,
        },
        "findings": findings,
        "cwe_classification": _build_cwe_classification(
            request.findings, verifications_by_finding,
        ),
        "evidence_timeline": _build_evidence_timeline(request.evidence, request.findings, request.verifications),
        "risk_summary": _build_risk_summary(request.findings, effective_status_by_finding, severity_by_finding, request.evidence, request.task, verifications_by_finding),
        "binary_protection_analysis": _build_binary_protection_analysis(request.evidence),
        "software_code_security": _build_software_code_security(
            request.findings,
            request.evidence,
            verifications_by_finding,
        ),
        "evidence": [item.model_dump(mode="json") for item in request.evidence],
        "verifications": [item.model_dump(mode="json") for item in request.verifications],
        "evidence_graph": build_evidence_graph(request.findings, request.evidence, request.verifications),
        "course_evaluation": _course_evaluation_block(request.evidence, request.task.task_id),
        "mock": mock_projection,
        # F2/F3: three-layer coverage projection read from shared evidence.
        # Never recomputed here; ft edge counts are NOT folded into line coverage.
        "coverage": _build_coverage_block(request.evidence),
        # Independent projection of the frozen reachability summary. It is NOT
        # merged into the coverage denominator and never re-classifies sinks.
        "sink_reachability": _build_sink_reachability_block(request.evidence),
        # AUD-15 T8: independent taint projection. It is a separate content key
        # (never merged into sink_reachability) and carries only frozen facts:
        # a missing stage is an explicit ``unavailable``, never omitted.
        "taint_reachability": _build_taint_reachability_block(request.evidence),
        # Stage 4.2: first-class, read-only projections of the artefacts this
        # system already produces.  Backward compatible: new keys only, and a
        # missing artefact reports ``unavailable`` with a reason instead of an
        # empty success.
        "execution_certificates": _build_execution_certificates(
            request.findings, verifications_by_finding,
        ),
        "patch_certificates": _build_patch_certificates(
            request.findings, verifications_by_finding, request.evidence, request.task.task_id,
        ),
        "skeptic_reviews": _build_skeptic_reviews(
            request.findings, request.evidence,
        ),
        # Phase 3.5: read-only task-level evidence reliability audit consuming
        # the exact same formal Evidence/Findings/Verifications without altering
        # VerificationAgent's status authority.
        "evidence_reliability_audit": reliability_audit,
        "stage_lineage": _build_stage_lineage(request.evidence),
        # WP0-F: project the durable decision/action/observation journal from
        # the same Task Evidence consumed by every report surface.
        "research_activity": _build_research_activity(
            request.evidence, report_task_id=request.task.task_id,
        ),
        # AUD-06: course-facing model disclosure (version / parameters / call
        # mode).  Projected from Task metadata + model-call Evidence + a
        # read-only Settings projection; unresolvable values stay null and are
        # listed in ``limitations.model_info_incomplete`` instead of invented.
        "model_info": model_info,
        "limitations": {
            "missing_evidence_ids": sorted(missing_evidence_ids),
            # Honesty gate: the projection may only claim the evidence chain is
            # complete when the referenced ids are ACTUALLY resolvable, not when
            # the list merely renders as empty.
            "evidence_complete": len(missing_evidence_ids) == 0,
            # AUD-10: record the execution profile next to the evidence facts so
            # an empty-findings report states which profile produced it.
            "execution_profile": execution_profile,
            "unverified_finding_ids": sorted(
                finding.vulnerability_id
                for finding in request.findings
                if finding.vulnerability_id not in verifications_by_finding
            ),
            # AUD-06: which model_info fields could not be resolved for this run.
            "model_info_incomplete": model_info_incomplete,
        }
    }

    collaboration = request.collaboration or {"review": {"status": "unrecorded"}}
    review_status = collaboration["review"]["status"]
    content["collaboration"] = collaboration
    content["limitations"]["review_status"] = review_status
    quality_advice = collaboration.get("quality_advice")
    if isinstance(quality_advice, dict):
        content["limitations"]["quality_advice_pending_count"] = quality_advice.get(
            "pending_count", 0
        )
        content["limitations"]["quality_advice_conflict_ids"] = list(
            quality_advice.get("conflict_ids") or []
        )
    needs_review = bool(missing_evidence_ids) or review_status in {
        "needs_review", "stale", "invalid", "unavailable",
    } or (bool(request.findings) and review_status != "passed")
    if isinstance(quality_advice, dict) and quality_advice.get("conflict_ids"):
        needs_review = True
    content["limitations"]["requires_review"] = needs_review
    if needs_review and request.collaboration:
        summary = content["risk_summary"]
        summary["headline"] = "需人工复核 · " + summary["headline"]
    scan_projection = _llm_scan_projection(request.evidence)
    if scan_projection is not None:
        # Derived from the scanner's TOOL_RESULT Evidence, not from Task
        # metadata, so historical Tasks without this key stay backward
        # compatible and the projection has exactly one producer.
        content["llm_vulnerability_scan"] = scan_projection
    # Hard security gate: no credential-shaped string may reach any report
    # surface, including values copied from Task/finding/evidence metadata.
    return _redact_secrets(content)


def _llm_scan_projection(evidence: list[Evidence]) -> dict[str, Any] | None:
    """Return the durable scan projection carried by one scan Evidence."""

    for item in evidence:
        projection = item.data.get("llm_vulnerability_scan")
        if isinstance(projection, dict):
            return projection
    return None


def _course_evaluation_block(
    evidence: list[Evidence], task_id: str,
) -> dict[str, Any] | None:
    """Project course results without treating them as vulnerability verdicts."""
    runs: list[dict[str, Any]] = []
    for item in evidence:
        if item.source != "course_task_execution":
            continue
        raw = item.data.get("course_task_result")
        try:
            result = CourseTaskExecutionResult.model_validate(raw)
        except Exception:
            runs.append({
                "evidence_id": item.evidence_id,
                "state": "invalid_evidence",
            })
            continue
        if result.task_id != task_id or item.task_id != task_id:
            runs.append({
                "evidence_id": item.evidence_id,
                "state": "identity_mismatch",
            })
            continue
        runs.append({
            "evidence_id": item.evidence_id,
            "result": result.model_dump(mode="json"),
        })
    if not runs:
        return None
    return {
        "runs": runs,
        "authority": "course_evaluator_only",
        "vulnerability_status_effect": "none",
    }


def _build_research_activity(
    evidence: list[Evidence], *, report_task_id: str,
) -> dict[str, Any]:
    """Project research-turn lifecycle facts without replaying or regrading them."""
    phase_by_stage = {
        "research_turn_decision": "decision",
        "research_turn_action_started": "action_started",
        "research_turn_action_failed": "action_failed",
        "research_turn_observation": "observation",
    }
    grouped: dict[tuple[str, str], dict[str, list[Evidence]]] = {}
    tasks_by_operation: dict[str, set[str]] = {}
    evidence_by_id: dict[str, list[Evidence]] = {}
    legacy_event_count = 0
    for item in evidence:
        evidence_by_id.setdefault(item.evidence_id, []).append(item)
        phase = phase_by_stage.get(str(item.data.get("stage", "")))
        if phase is None:
            continue
        operation_id = item.data.get("operation_id")
        if not isinstance(operation_id, str) or not operation_id.strip():
            legacy_event_count += 1
            continue
        tasks_by_operation.setdefault(operation_id, set()).add(item.task_id)
        grouped.setdefault((operation_id, item.task_id), {}).setdefault(phase, []).append(item)

    operations: list[dict[str, Any]] = []
    for (operation_id, event_task_id), events in grouped.items():
        decisions = events.get("decision", [])
        starts = events.get("action_started", [])
        failures = events.get("action_failed", [])
        observations = events.get("observation", [])
        decision = decisions[0] if decisions else None
        start = starts[0] if starts else None
        failure = failures[0] if failures else None
        observation = observations[0] if observations else None
        ambiguous = any(len(events.get(phase, [])) > 1 for phase in phase_by_stage.values())
        task_identity_mismatch = (
            event_task_id != report_task_id
            or len(tasks_by_operation.get(operation_id, ())) > 1
        )
        raw_actual_action = (
            observation.data.get("actual_action") if observation is not None
            else failure.data.get("actual_action") if failure is not None
            else None
        )
        actual_action, actual_action_identity_mismatch, actual_action_invalid = (
            _sanitize_research_actual_action(raw_actual_action, operation_id)
        )
        linked_events = [*starts, *failures, *observations]
        broken_link = (
            len(decisions) != 1
            or any(
                item.data.get("decision_evidence_id") != decision.evidence_id
                for item in linked_events
            )
        )
        result_evidence_id = (
            observation.data.get("result_evidence_id")
            if observation is not None else None
        )
        result_stage_by_adapter = {
            "LonghaulCampaign.execute_chunk": "longhaul_chunk",
            "EpisodeRunner.run_episodes": "episode_execution_result",
            "Discovery.run_direction_pilot": "direction_pilot_result",
            "Discovery.run_harness_smoke": "harness_smoke_result",
            "Discovery.build_coverage": "coverage_runner_action_result",
            "Discovery.replay_coverage": "coverage_runner_action_result",
            "Discovery.export_coverage": "coverage_runner_action_result",
            "Discovery.build_harness": "harness_build_action_result",
            "Discovery.check_harness_binary": "harness_binary_check_result",
            "Discovery.inspect_custom_mutator": "custom_mutator_probe_result",
            "Discovery.measure_build_identity": "build_identity_probe_result",
            "Discovery.probe_focus_function_support": "focus_function_probe_result",
            "Discovery.probe_toolchain_identity": "toolchain_probe_result",
            "Discovery.export_episode_artifacts": "episode_artifact_readback_result",
            "Discovery.export_longhaul_artifacts": "longhaul_artifact_readback_result",
            "Discovery.improve_harness": "harness_coverage_improvement",
            "improve_harness": "harness_coverage_improvement",
        }
        expected_result_stage = (
            result_stage_by_adapter.get(str(start.data.get("adapter_action", "")))
            if start is not None else None
        )
        expects_adapter_result = observation is not None and expected_result_stage is not None
        result_candidates = (
            evidence_by_id.get(result_evidence_id, [])
            if isinstance(result_evidence_id, str) else []
        )
        linked_result = result_candidates[0] if len(result_candidates) == 1 else None
        result_evidence_link_valid = (
            linked_result is not None
            and linked_result.task_id == event_task_id
            and linked_result.data.get("stage") == expected_result_stage
            and linked_result.data.get("operation_id") == operation_id
            and linked_result.data.get("decision_evidence_id")
            == decision.evidence_id
            and linked_result.data.get("run_id")
            == observation.data.get("run_id")
        )
        broken_result_link = (
            (expects_adapter_result and not result_evidence_link_valid)
            or (result_evidence_id is not None and not result_evidence_link_valid)
        )
        impossible_order = (
            (failures and not starts)
            or (observations and not starts)
            or (failures and observations)
        )
        if (
            ambiguous or task_identity_mismatch or broken_link or impossible_order
            or actual_action_identity_mismatch or actual_action_invalid
            or broken_result_link
        ):
            state = "conflict"
        elif not starts:
            state = "decision_only"
        elif failures:
            state = "failed_unknown"
        elif observations:
            state = "observed"
        else:
            state = "interrupted_unknown"

        source = observation or failure or start or decision
        assert source is not None
        requested_action = None
        adapter_action = None
        actual_action_status = "unknown"
        round_no = None
        if decision is not None:
            requested_action = decision.data.get("requested_action", decision.data.get("action"))
            round_no = decision.data.get("round_no")
        if start is not None:
            adapter_action = start.data.get("adapter_action")
        if observation is not None:
            actual_action_status = observation.data.get("actual_action_status", "unknown")
        elif failure is not None:
            actual_action_status = failure.data.get("actual_action_status", "unknown")

        def bounded_label(value: object, *, limit: int = 160) -> str | None:
            return value[:limit] if isinstance(value, str) and value else None

        operations.append({
            "operation_id": operation_id[:160],
            "round_no": round_no if type(round_no) is int and round_no >= 0 else None,
            "requested_action": bounded_label(requested_action),
            "adapter_action": bounded_label(adapter_action),
            "actual_action": actual_action,
            "actual_action_status": bounded_label(actual_action_status) or "unknown",
            "result_evidence_id": (
                linked_result.evidence_id if result_evidence_link_valid else None
            ),
            "result_evidence_status": (
                "verified" if result_evidence_link_valid
                else "conflict" if broken_result_link
                else "not_applicable"
            ),
            "state": state,
            "task_identity_mismatch": task_identity_mismatch,
            "failure_kind": bounded_label(
                failure.data.get("failure_kind") if failure is not None else None,
            ),
            "evidence_ids": {
                phase: [item.evidence_id for item in phase_events[:16]]
                for phase, phase_events in events.items()
            },
            "evidence_ids_truncated": {
                phase: len(phase_events) > 16
                for phase, phase_events in events.items()
            },
            "task_id": event_task_id,
        })

    operations.sort(key=lambda item: (
        item["round_no"] if item["round_no"] is not None else 2**31,
        item["operation_id"],
    ))
    limit = 64
    truncated = len(operations) > limit
    unresolved = sum(
        item["state"] in {"failed_unknown", "interrupted_unknown", "conflict"}
        for item in operations
    )
    task_identity_mismatch_count = sum(
        item["task_identity_mismatch"] for item in operations
    )
    operation_count = len(operations)
    operations = operations[:limit]
    return {
        "schema": "research-activity/1",
        "operations": operations,
        "operation_count": operation_count,
        "unresolved_operation_count": unresolved,
        "task_identity_mismatch_count": task_identity_mismatch_count,
        "legacy_event_count_without_operation_id": legacy_event_count,
        "truncated": truncated,
    }


def _sanitize_research_actual_action(
    value: object, expected_operation_id: str,
) -> tuple[dict[str, Any] | str | None, bool, bool]:
    """Keep only Runner identity fields; never copy command text into reports."""
    if value is None:
        return None, False, False
    if isinstance(value, str):
        if re.fullmatch(r"[A-Za-z0-9_.:-]{1,512}", value):
            return value, False, False
        return None, False, True
    if not isinstance(value, dict):
        return None, False, True
    if value.get("operation_id") != expected_operation_id:
        return None, True, False

    calls_raw = value.get("calls")
    if not isinstance(calls_raw, list):
        return None, False, True
    calls: list[dict[str, Any]] = []
    invalid = False
    for call in calls_raw[:32]:
        if not isinstance(call, dict):
            invalid = True
            continue
        command_hash = call.get("inner_command_sha256")
        argv_hash = call.get("runner_argv_sha256")
        if (
            not isinstance(command_hash, str)
            or not re.fullmatch(r"[0-9a-f]{64}", command_hash)
            or not isinstance(argv_hash, str)
            or not re.fullmatch(r"[0-9a-f]{64}", argv_hash)
        ):
            invalid = True
            continue
        timeout = call.get("timeout_seconds")
        if (
            isinstance(timeout, bool) or not isinstance(timeout, (int, float))
            or not math.isfinite(float(timeout)) or timeout < 0 or timeout > 86400
        ):
            invalid = True
            continue
        calls.append({
            "runner": call.get("runner")[:120]
            if isinstance(call.get("runner"), str) else "unknown",
            "image": call.get("image")[:200]
            if isinstance(call.get("image"), str) else "unknown",
            "container_name": call.get("container_name")[:120]
            if isinstance(call.get("container_name"), str) else "unknown",
            "timeout_seconds": round(float(timeout), 3),
            "inner_command_sha256": command_hash,
            "runner_argv_sha256": argv_hash,
        })
    call_count = value.get("call_count")
    if (
        isinstance(call_count, bool) or not isinstance(call_count, int)
        or call_count < len(calls) or call_count > 100000
        or type(value.get("truncated")) is not bool
    ):
        invalid = True
        call_count = len(calls)
    return ({
        "operation_id": expected_operation_id,
        "calls": calls,
        "call_count": call_count,
        "truncated": (
            bool(value.get("truncated"))
            or call_count > len(calls)
            or len(calls_raw) > 32
        ),
    }, False, invalid)


_SOFTWARE_CODE_TYPES = frozenset(
    {
        "integer_overflow",
        "integer_underflow",
        "integer_boundary_error",
        "buffer_overflow",
        "stack_buffer_overflow",
        "heap_buffer_overflow",
        "array_out_of_bounds",
        "input_validation_missing",
        "null_pointer_dereference",
        "resource_leak",
        "interface_access_control_missing",
        "configuration_authorization_missing",
    }
)


def _build_software_code_security(
    findings: list[VulnerabilityCandidate],
    evidence: list[Evidence],
    verifications: dict[str, VerificationResult],
) -> dict[str, Any]:
    """Build a deterministic dossier chapter from public contracts only."""

    selected = [
        finding
        for finding in findings
        if finding.metadata.get("audit_domain") == "software_code"
        or finding.vulnerability_type in _SOFTWARE_CODE_TYPES
    ]
    severity_counts = {label: 0 for label in _severity_labels()}
    type_counts: dict[str, int] = {}
    dossiers: list[dict[str, Any]] = []
    for finding in selected:
        verification = verifications.get(finding.vulnerability_id)
        # Stage-D / AUD-06: dossier stats use the verification-bound grade, and
        # an unverified dossier lands in its own bucket.
        severity_counts[_severity_bucket(finding, verification)] += 1
        classified_type = str(finding.metadata.get("risk_subtype") or finding.vulnerability_type)
        type_counts[classified_type] = type_counts.get(classified_type, 0) + 1
        related = _evidence_for_finding(finding, verification, evidence)
        model_assessment = next(
            (
                item.data
                for item in related
                if item.evidence_type is EvidenceType.MODEL_REASONING_SUMMARY
                and item.source == "code_audit"
            ),
            None,
        )
        dynamic_result = next(
            (
                item.data
                for item in related
                if item.evidence_type in {
                    EvidenceType.RUNTIME_TRACE,
                    EvidenceType.CRASH_LOG,
                    EvidenceType.SANITIZER_OUTPUT,
                }
                and item.source == "controlled_robustness"
            ),
            None,
        )
        evidence_chain = []
        stages = (
            ("source_location", {EvidenceType.SOURCE_LOCATION}),
            ("control_flow_path", {EvidenceType.CFG_PATH}),
            ("taint_path", {EvidenceType.TAINT_PATH, EvidenceType.DATA_FLOW}),
            ("candidate_rule", {EvidenceType.TOOL_RESULT}),
            ("dynamic_validation", {EvidenceType.RUNTIME_TRACE, EvidenceType.CRASH_LOG, EvidenceType.SANITIZER_OUTPUT}),
            ("agent_assessment", {EvidenceType.MODEL_REASONING_SUMMARY}),
            ("independent_verification", {EvidenceType.VERIFICATION_RESULT}),
        )
        for stage, kinds in stages:
            for item in related:
                if item.evidence_type in kinds:
                    evidence_chain.append(
                        {
                            "stage": stage,
                            "evidence_id": item.evidence_id,
                            "source": item.source,
                            "description": item.description,
                        }
                    )
        location = finding.location.model_dump(mode="json") if finding.location else None
        generic_remediation = _remediation_block(
            finding,
            _effective_status(finding, verification),
            severity_rank(_authoritative_severity(finding, verification)),
        )
        dossiers.append(
            {
                "dossier_id": f"dossier-{finding.vulnerability_id}",
                "finding_id": finding.vulnerability_id,
                "vulnerability_type": finding.vulnerability_type,
                "risk_subtype": finding.metadata.get("risk_subtype"),
                "cwe_id": normalize_cwe(finding.cwe_id),
                "title": finding.title,
                # Stage-D: authoritative grade from the verification boundary;
                # the discovery-side raw suggestion is kept separately.
                "risk_level": severity_label(
                    _authoritative_severity(finding, verification)
                ),
                "risk_level_raw_discovery": severity_label(finding.severity),
                "status": _effective_status(finding, verification),
                "source_location": location,
                "control_flow_path": finding.metadata.get("cfg_path", []),
                "taint_path": finding.metadata.get("taint_path", []),
                "candidate_rule": {
                    "rule_id": finding.metadata.get("rule_id"),
                    "engine": finding.metadata.get("analysis_engine"),
                    "sink": finding.metadata.get("sink"),
                    "guard_observed": finding.metadata.get("guard_observed"),
                },
                "static_evidence": [
                    item.model_dump(mode="json")
                    for item in related
                    if item.evidence_type in {
                        EvidenceType.SOURCE_LOCATION,
                        EvidenceType.CODE_SNIPPET,
                        EvidenceType.CFG_PATH,
                        EvidenceType.TAINT_PATH,
                        EvidenceType.DATA_FLOW,
                        EvidenceType.TOOL_RESULT,
                    }
                ],
                "dynamic_validation": dynamic_result,
                "agent_assessment": model_assessment,
                "independent_verification": (
                    verification.model_dump(mode="json") if verification else None
                ),
                "remediation": {
                    **generic_remediation,
                    "agent_summary": (
                        model_assessment.get("remediation_summary")
                        if isinstance(model_assessment, dict)
                        else None
                    ),
                    "agent_actions": (
                        model_assessment.get("remediation_actions", [])
                        if isinstance(model_assessment, dict)
                        else []
                    ),
                },
                "evidence_chain": evidence_chain,
                "compliance_notice": COMPLIANCE_NOTICE,
            }
        )
    return {
        "title": "大模型服务代码安全审计",
        "finding_count": len(selected),
        "risk_level_distribution": severity_counts,
        "vulnerability_type_distribution": dict(sorted(type_counts.items())),
        "dossiers": dossiers,
        "compliance_notice": COMPLIANCE_NOTICE,
    }


def _evidence_for_finding(
    finding: VulnerabilityCandidate,
    verification: VerificationResult | None,
    evidence: list[Evidence],
) -> list[Evidence]:
    linked_ids = set(finding.evidence_ids)
    if verification is not None:
        linked_ids.update(verification.evidence_ids)
    return [
        item
        for item in evidence
        if item.evidence_id in linked_ids
        or item.data.get("finding_id") == finding.vulnerability_id
        or item.data.get("vulnerability_id") == finding.vulnerability_id
    ]


def _build_binary_protection_analysis(evidence: list[Evidence]) -> dict[str, Any] | None:
    """Build the dedicated protected-program chapter from evidence only."""

    restoration = next((item for item in evidence if item.source == "program_restoration"), None)
    deobfuscation = next((item for item in evidence if item.source == "code_deobfuscation"), None)
    reverse = next((item for item in evidence if item.source == "binary_reverse"), None)
    if restoration is None and deobfuscation is None and reverse is None:
        return None
    restore_data = restoration.data if restoration is not None else {}
    deobf_data = deobfuscation.data if deobfuscation is not None else {}
    reverse_data = reverse.data if reverse is not None else {}
    protection = restore_data.get("protection", {})
    selected = protection.get("selected") if isinstance(protection, dict) else None
    readability = deobf_data.get("readability", {})
    instruction_recovery = deobf_data.get("instruction_recovery", {})
    functions = instruction_recovery.get("functions", []) if isinstance(instruction_recovery, dict) else []
    validation = restore_data.get("validation", {})
    return {
        "title": "二进制程序保护分析专项",
        "protection": selected if isinstance(selected, dict) else None,
        "declared_protection": protection.get("declared_protection") if isinstance(protection, dict) else None,
        "strategy": restore_data.get("strategy", []),
        "restoration": {
            "status": restore_data.get("status", "not_run"),
            "success": bool(restore_data.get("success", False)),
            "metrics": restore_data.get("metrics", {}),
            "validation": validation if isinstance(validation, dict) else {},
            "records": restore_data.get("records", []),
        },
        "reverse_analysis": {
            "function_count": reverse_data.get("function_count", 0),
            "pseudocode_count": reverse_data.get("pseudocode_count", 0),
            "cfg_node_count": reverse_data.get("cfg_node_count", 0),
            "parseable": validation.get("parseable", bool(reverse)) if isinstance(validation, dict) else bool(reverse),
        },
        "deobfuscation": {
            "detected_types": deobf_data.get("detected_types", []),
            "readability": readability if isinstance(readability, dict) else {},
            "recovered_function_count": len(functions) if isinstance(functions, list) else 0,
            "string_count": deobf_data.get("string_recovery", {}).get("decoded_count", 0),
            "before_after_examples": functions[:3] if isinstance(functions, list) else [],
        },
        "evidence_chain": [
            {"stage": stage, "evidence_id": item.evidence_id, "source": item.source}
            for stage, item in (
                ("protection_identification_and_restoration", restoration),
                ("structure_and_decompilation", reverse),
                ("deobfuscation_and_readability", deobfuscation),
            )
            if item is not None
        ],
    }


def _effective_status(finding: VulnerabilityCandidate, verification: VerificationResult | None) -> str:
    """AUD-06: the report status is the verification status or ``unverified``.

    It must never fall back to ``finding.status``: an imported case or a
    hand-written VerificationResult-less finding can carry a discovery-side
    ``confirmed`` that no independent verification ever produced.
    """
    if verification is not None:
        return verification.status.value
    return UNVERIFIED_STATUS


def _status_authority(verification: VerificationResult | None) -> str:
    """AUD-06: which authority backs the displayed status."""
    return "verification" if verification is not None else "discovery"


def _severity_block(value: str | None) -> dict[str, Any]:
    return {
        "raw": value,
        "label": severity_label(value),
        "rank": severity_rank(value),
        "cn": severity_cn(value),
    }


def _authoritative_severity(
    finding: VulnerabilityCandidate,
    verification: VerificationResult | None,
) -> str | None:
    """Stage-D / AUD-06: the verification-bound grade is the SINGLE authority.

    The grade is read from the verification result first (``verification.metadata``
    is the sealed verdict produced by the evidence-based verifier); the copy the
    verification agent stamps onto ``finding.metadata`` is the same value and is
    used only when the verification object itself carries no assessment.

    The discovery-side ``finding.severity`` is only a raw suggestion and is
    projected separately in the per-finding ``severity`` block.  When the
    verification boundary never sealed an evidence-based grade (absent,
    ``unknown`` or ``unassessed``), we return ``None`` so the finding lands in
    the UNKNOWN bucket (rank 0) -- the report must NOT fall back to the
    discovery-side guess to fill the gap.
    """
    if verification is None:
        return None
    grade = _grade_from_metadata(verification.metadata)
    if grade is None:
        grade = _grade_from_metadata(finding.metadata)
    return grade


def _grade_from_metadata(metadata: Any) -> str | None:
    if not isinstance(metadata, dict):
        return None
    sa = metadata.get("severity_assessment")
    if not isinstance(sa, dict):
        return None
    grade = sa.get("grade")
    if isinstance(grade, str):
        cleaned = grade.strip()
        if cleaned and cleaned.lower() not in ("unknown", "unassessed", "n/a", ""):
            return cleaned
    return None


def _severity_assessment_block(
    finding: VulnerabilityCandidate,
    verification: VerificationResult | None,
) -> dict[str, Any]:
    """Project the evidence-based severity assessment sealed upstream.

    The report never re-grades: it reads the assessment produced by the
    verification boundary (``verification.metadata`` first, then the copy on
    ``finding.metadata``).  ``authority`` tells the reader where it came from;
    when no verification exists the grade is ``unassessed`` rather than inferred
    from the title/CWE.
    """
    source = None
    if verification is not None and isinstance(
        verification.metadata.get("severity_assessment"), dict,
    ):
        sa = verification.metadata["severity_assessment"]
        source = "verification"
    else:
        sa = finding.metadata.get("severity_assessment")
        if verification is None:
            source = "discovery_metadata" if isinstance(sa, dict) else "none"
        else:
            source = "finding_metadata" if isinstance(sa, dict) else "none"
    if not isinstance(sa, dict):
        return {
            "grade": "unassessed",
            "evidence_based": False,
            "authority": source,
            "rationale": ["severity not evidence-assessed by the verification boundary"],
            "facts": {},
        }
    return {
        "grade": sa.get("grade", "unknown"),
        "evidence_based": bool(sa.get("evidence_based", False)),
        "authority": source,
        "rationale": list(sa.get("rationale", [])),
        "facts": sa.get("facts", {}) or {},
    }


def _case_pack_block(
    finding: VulnerabilityCandidate,
    verification: VerificationResult | None,
    evidence: list[Evidence],
    task: Any,
) -> dict[str, Any]:
    """Build the per-finding case pack from formal context and project integrity.

    This is a projection of the same formal objects the rest of the report uses;
    it does not re-judge the vulnerability.
    P1: the pack now passes through ``validate_case_pack_or_raise`` before the
    report is exported.  A pack that fails the formal gate is flagged
    ``validated=False`` with the problems listed -- it is NEVER silently counted
    as complete.
    """
    from vulnagent.cases.case_pack import (
        CasePackValidationError,
        validate_case_pack_or_raise,
    )
    pack = build_case_pack_from_context(
        finding, verification, evidence, task=task
    )
    integ = pack.integrity
    validated = True
    problems: list[str] = []
    required_ids = list(finding.evidence_ids)
    if verification is not None:
        required_ids.extend(verification.evidence_ids)

    # Stage-D: identity is per-role.  The task id is NOT a run id -- it is
    # only used to bind evidence to THIS task.  Discovery evidence must bind to
    # the discovery run sealed on the finding, and verification evidence must
    # bind to the INDEPENDENT verification run (never the discovery run).
    # Missing run ids, mismatches and role conflicts are explicit failures.
    meta = getattr(finding, "metadata", {}) or {}
    discovery_run_id = str(meta.get("run_id") or meta.get("discovery_run_id") or "")
    vmeta = getattr(verification, "metadata", {}) or {}
    verification_run_id = ""
    if verification is not None:
        verification_run_id = str(
            vmeta.get("independent_run_id") or vmeta.get("verification_run_id") or ""
        )
    # G4 CasePack: evidence production role is determined by the trusted
    # producer (Evidence.source / created_by), NOT by which list the id happens
    # to appear in.  The finding's evidence_ids may carry the VERIFICATION_RESULT
    # verdict evidence (VerificationAgent appends it to the finding), and the
    # verdict's evidence_ids may carry base-rule evidence -- treating either
    # list wholesale as one role mis-binds run identity.  A verification_record
    # also seals the formal verification_evidence_ids; prefer that when present.
    ev_by_id = {e.evidence_id: e for e in evidence}

    def _is_verification_role(eid: str) -> bool:
        e = ev_by_id.get(eid)
        if e is None:
            return False
        src = (getattr(e, "source", "") or "")
        by = (getattr(e, "created_by", "") or "")
        return src == "verification" or by == "verification" or (
            src.startswith("verification") or by.startswith("verification")
        )

    # Seal the formal verification evidence set from the verification_record
    # when present; otherwise classify by producer.
    sealed_ver_ids: list[str] = []
    rec = vmeta.get("verification_record") if verification is not None else None
    if isinstance(rec, dict):
        sealed_ver_ids = [str(x) for x in (rec.get("verification_evidence_ids") or [])]

    candidate_ver_ids: list[str] = []
    if verification is not None:
        candidate_ver_ids = list(verification.evidence_ids)
    # The verdict evidence appended to the finding by VerificationAgent is also
    # verification-role.
    for eid in finding.evidence_ids:
        if _is_verification_role(eid):
            candidate_ver_ids.append(eid)

    verification_evidence_ids = list(dict.fromkeys(
        sealed_ver_ids or candidate_ver_ids
    ))
    # Discovery evidence = finding evidence ids that are NOT verification-role.
    discovery_evidence_ids = [
        eid for eid in finding.evidence_ids if not _is_verification_role(eid)
    ]

    # G4: explicit independence gate -- discovery and verification run ids must
    # differ when both are present.  Same run id masquerading as independent
    # review is rejected here.
    task_id = getattr(task, "task_id", "") or ""
    # AUD-10: the case-pack gate reads the SOURCE RUN's profile from the task,
    # not the current report process.  The finding is passed so a mock-marked
    # finding is rejected even when the profile key is missing.
    source_profile = str(
        (getattr(task, "metadata", {}) or {}).get("execution_profile", "") or ""
    )
    try:
        validate_case_pack_or_raise(
            pack, evidence=evidence, required_evidence_ids=required_ids,
            expected_task_id=task_id,
            discovery_run_id=discovery_run_id,
            verification_run_id=verification_run_id,
            discovery_evidence_ids=discovery_evidence_ids,
            verification_evidence_ids=verification_evidence_ids,
            profile=source_profile,
            findings=(finding,),
        )
    except CasePackValidationError as exc:
        validated = False
        problems = list(exc.problems)
    return {
        "case_id": pack.case_id,
        "complete": pack.complete,
        "validated": validated,
        "validation_problems": problems,
        "integrity": integ.as_dict() if integ is not None else None,
        "dimensions": {d.key: d.status for d in pack.dimensions},
    }


def _independent_root_cause_count(findings: list[VulnerabilityCandidate]) -> int:
    """Count distinct root causes via the multi-dimensional dedup key sealed on
    each finding.  The discovery-side stack hash is only the initial bucket;
    grouping here uses the verification-boundary ``root_cause_identity.dedup_key``.
    """
    keys = set()
    for f in findings:
        rci = f.metadata.get("root_cause_identity")
        if isinstance(rci, dict) and rci.get("dedup_key"):
            keys.add(rci["dedup_key"])
    return len(keys)


def _reasoning_block(
    finding: VulnerabilityCandidate,
    verification: VerificationResult | None,
    effective_status: str,
    evidence_by_id: dict[str, Evidence],
) -> dict[str, Any]:
    verification_present = verification is not None
    based_on = sorted(
        evidence_id
        for evidence_id in (verification.evidence_ids if verification is not None else [])
        if evidence_id in evidence_by_id
    )
    return {
        "verification_present": verification_present,
        "verified": verification_present,
        "status": effective_status,
        "confidence": verification.confidence if verification is not None else None,
        "rationale": verification.rationale if verification is not None else None,
        "based_on_evidence_ids": based_on,
        "note": _REASONING_NOTES.get(effective_status, _UNVERIFIED_NOTE),
    }


def _verification_assessment_block(
    finding: VulnerabilityCandidate,
    verification: VerificationResult | None,
) -> dict[str, Any]:
    """Project independent-verification dimensions without inventing verdicts.

    The four-tuple remains internal metadata, so this report projection is the
    shared presentation boundary for JSON, HTML and PDF.  Missing fields stay
    unknown; novelty and course eligibility are never inferred from a crash.
    """
    finding_meta = finding.metadata if isinstance(finding.metadata, dict) else {}
    verification_meta = (
        verification.metadata
        if verification is not None and isinstance(verification.metadata, dict)
        else {}
    )
    record = verification_meta.get("verification_record")
    record = record if isinstance(record, dict) else {}
    replay_envelope = verification_meta.get("replay_metadata")
    if not isinstance(replay_envelope, dict):
        replay_envelope = verification_meta.get("replay")
    replay_envelope = replay_envelope if isinstance(replay_envelope, dict) else {}
    replay_meta = replay_envelope.get("replay")
    if not isinstance(replay_meta, dict):
        replay_meta = replay_envelope

    def observed(key: str) -> Any:
        for source in (record, verification_meta, replay_meta):
            if key in source:
                return source[key]
        return None

    fault_reproduced = observed("fault_reproduced")
    root_cause_supported = observed("root_cause_supported")
    fix_validated = observed("fix_validated")
    course_judge_status = observed("course_judge_status")
    if not isinstance(course_judge_status, str) or not course_judge_status:
        course_judge_status = "not_judged"

    novelty_status = finding_meta.get("novelty_status")
    if not isinstance(novelty_status, str) or not novelty_status:
        novelty_assessment = finding_meta.get("novelty_assessment")
        novelty_status = (
            novelty_assessment.get("status")
            if isinstance(novelty_assessment, dict)
            else None
        )
    if not isinstance(novelty_status, str) or not novelty_status:
        novelty_status = "not_assessed"

    failure_classification = verification_meta.get("failure_classification")
    if not isinstance(failure_classification, str) or not failure_classification:
        failure_classification = replay_envelope.get("failure_classification")
    if not isinstance(failure_classification, str) or not failure_classification:
        failure_classification = replay_meta.get("failure_classification")
    if not isinstance(failure_classification, str) or not failure_classification:
        failure_classification = None
    # Older persisted verdicts can contain the wrapper's generic fallback
    # even though their structured replay tuple proves that execution reached
    # the target. Re-project the classification from those observed facts so
    # historical reports rendered with the current code do not call a missing
    # legal regression sample an environment failure.
    if failure_classification == "harness_env_fault":
        if fault_reproduced is True and root_cause_supported is True:
            failure_classification = (
                "fix_validation_inconclusive"
                if fix_validated is None
                else "fix_validation_failed"
                if fix_validated is False
                else "verification_state_inconsistent"
            )
        elif fault_reproduced is True:
            failure_classification = (
                "root_cause_unsupported"
                if root_cause_supported is False
                else "root_cause_inconclusive"
            )
        elif fault_reproduced is False:
            failure_classification = "replay_not_reproduced"

    lifecycle_raw = verification_meta.get("crash_lifecycle")
    if not isinstance(lifecycle_raw, dict):
        lifecycle_raw = finding_meta.get("crash_lifecycle")
    lifecycle_raw = lifecycle_raw if isinstance(lifecycle_raw, dict) else {}
    lifecycle_stages_raw = lifecycle_raw.get("stages")
    lifecycle_stages_raw = (
        lifecycle_stages_raw if isinstance(lifecycle_stages_raw, dict) else {}
    )
    lifecycle_fields = {
        "raw_sample": (
            "status", "input_sha256", "artifact_sha256", "input_evidence_id",
            "crash_log_evidence_id", "discovery_run_id", "episode_id",
            "round_index", "build_id",
        ),
        "dedup": (
            "status", "key", "fingerprint_kind", "related_crash_count",
            "identity_basis",
        ),
        "minimization": (
            "status", "source_input_sha256", "minimized_input_sha256",
            "evidence_id",
        ),
        "independent_replay": (
            "status", "input_role", "input_sha256", "replay_job_id", "run_id",
            "fault_reproduced", "root_cause_supported", "input_sha256_match",
            "source_build_match", "evidence_ids",
        ),
        "fixed_comparison": (
            "status", "same_input", "input_role", "input_sha256",
            "fixed_commit", "fixed_build_hash", "course_judge_status",
        ),
        "build_reproducibility": (
            "status", "comparison_basis", "discovery_binary_sha256",
            "independent_binary_sha256", "changes_verdict",
        ),
        "handoff": (
            "status", "candidate_status", "next_action", "reason",
            "terminal_for_verification_attempt",
        ),
    }
    lifecycle_stages = {
        stage: {
            field: stage_raw[field]
            for field in allowed_fields
            if field in stage_raw
        }
        for stage, allowed_fields in lifecycle_fields.items()
        if isinstance((stage_raw := lifecycle_stages_raw.get(stage)), dict)
    }
    lifecycle_missing = lifecycle_raw.get("missing_stages")
    if not isinstance(lifecycle_missing, list):
        lifecycle_missing = []
    lifecycle_missing = [
        str(item) for item in lifecycle_missing if isinstance(item, str)
    ]
    lifecycle_status = lifecycle_raw.get("completion_status")
    if lifecycle_status not in {"closed", "incomplete"}:
        lifecycle_status = "incomplete" if lifecycle_stages else "unavailable"
    lifecycle_names = {
        "raw_sample_identity": "原始样例身份",
        "dedup": "去重归组",
        "minimization": "最小化样例",
        "independent_minimized_replay": "最小化样例独立重放",
        "fixed_comparison": "修复版对照",
        "fixed_comparison_on_minimized_poc": "同一最小化样例修复版对照",
    }
    lifecycle_summary = (
        "崩溃生命周期已闭合"
        if lifecycle_status == "closed"
        else "崩溃生命周期未闭合"
    )
    if lifecycle_missing:
        lifecycle_summary += "；待完成：" + "、".join(
            lifecycle_names.get(item, item) for item in lifecycle_missing
        )
    replay_stage = lifecycle_stages.get("independent_replay", {})
    fixed_stage = lifecycle_stages.get("fixed_comparison", {})
    if replay_stage.get("input_role") == "raw_sample":
        lifecycle_summary += "；当前独立重放使用原始样例"
    if fixed_stage.get("input_role") == "raw_sample":
        lifecycle_summary += "；修复版对照使用原始样例"
    build_stage = lifecycle_stages.get("build_reproducibility", {})
    build_repro_labels = {
        "matched": "独立重建二进制与发现构建的完整 SHA-256 一致",
        "different": "独立重建二进制与发现构建的完整 SHA-256 不同（仅记录差异，不改变漏洞裁决）",
        "unavailable": "独立重建二进制摘要无法比较",
    }
    if build_stage:
        lifecycle_summary += "；" + build_repro_labels.get(
            str(build_stage.get("status") or "unavailable"),
            "独立重建二进制可复现性未知",
        )
    handoff_stage = lifecycle_stages.get("handoff", {})
    handoff_labels = {
        "completed": "交接状态：独立复现与修复对照已完成",
        "completed_not_reproduced": "交接状态：独立重放未复现，按复核结果结束",
        "verification_inconclusive": "交接状态：独立复核未得出结论，需解决身份或环境问题",
        "root_cause_inconclusive": "交接状态：需补充根因复核证据",
        "awaiting_fixed_sources": "后续交接：等待身份绑定的 fixed 源码；当前候选保持 UNCERTAIN",
        "fixed_comparison_failed": "交接状态：修复版对照失败，需检查构建或运行证据",
        "fixed_comparison_inconclusive": "交接状态：修复版对照尚无结论，需补齐运行或回归证据",
    }
    if handoff_stage:
        lifecycle_summary += "；" + handoff_labels.get(
            str(handoff_stage.get("status") or ""),
            "交接状态：待人工核对",
        )
    crash_lifecycle = {
        "schema": lifecycle_raw.get("schema") or "crash-lifecycle/1",
        "completion_status": lifecycle_status,
        "missing_stages": lifecycle_missing,
        "stages": lifecycle_stages,
        "summary": lifecycle_summary,
    }

    # Recompute the coarse presentation label from the four authoritative
    # dimensions.  This also corrects historical records where None was
    # serialized with the old, misleading "not_reproduced" label.
    if verification is None:
        verdict_label = "not_assessed"
    elif fault_reproduced is None:
        verdict_label = "verification_unavailable"
    elif fault_reproduced is False:
        verdict_label = "not_reproduced"
    elif root_cause_supported is False:
        verdict_label = "root_cause_unconfirmed"
    elif root_cause_supported is None:
        verdict_label = "root_cause_unavailable"
    elif fix_validated is True:
        verdict_label = "reproduced_and_fixed"
    else:
        verdict_label = "fault_reproduced_fix_unvalidated"

    verdict_labels = {
        "not_assessed": "未提供独立复核",
        "verification_unavailable": "复核未得出结论",
        "not_reproduced": "独立复跑未复现故障",
        "root_cause_unconfirmed": "故障已观察，候选根因未获支持",
        "root_cause_unavailable": "故障已复现，但候选根因尚无法判定",
        "reproduced_and_fixed": "故障、根因与修复均通过独立复核",
        "fault_reproduced_fix_unvalidated": "故障已复现，修复尚未验证",
    }
    novelty_labels = {
        "not_assessed": "待查",
        "novelty_unverified": "待外部核查",
        "known_disclosed": "已知披露",
        "novelty_externally_confirmed": "外部确认新颖性",
    }
    course_labels = {
        "not_judged": "未裁定",
        "pending": "待裁定",
        "passed": "外部裁判通过",
        "rejected": "外部裁判拒绝",
    }
    fault_label = "是" if fault_reproduced is True else (
        "否" if fault_reproduced is False else "未知"
    )
    root_label = "是" if root_cause_supported is True else (
        "否" if root_cause_supported is False else "未知"
    )
    fixed_compared = replay_meta.get("fixed_compared") is True
    fixed_terminal_state = replay_meta.get("fixed_terminal_state")
    if fix_validated is True:
        fix_label = "已验证"
    elif fix_validated is False:
        fix_label = "验证未通过"
    elif fixed_compared and fixed_terminal_state == "normal_exit":
        fix_label = "同一故障输入下修复版正常退出；合法功能回归未验证"
    else:
        fix_label = "未验证/未提供修复版"
    display_rationale = _verification_display_rationale(
        verification,
        fault_reproduced=fault_reproduced,
        root_cause_supported=root_cause_supported,
        fix_validated=fix_validated,
        replay_meta=replay_meta,
    )
    if verification is None:
        summary = (
            "未提供独立复核结果；新颖性：待查；课程评定：未裁定"
        )
    else:
        summary = (
            f"故障复现：{fault_label}；根因支持：{root_label}；"
            f"修复验证：{fix_label}；"
            f"新颖性：{novelty_labels.get(novelty_status, novelty_status)}；"
            f"课程评定：{course_labels.get(course_judge_status, course_judge_status)}；"
            f"复核状态：{verdict_labels.get(verdict_label, verdict_label)}"
        )
        if failure_classification:
            summary += f"；执行/环境分类：{failure_classification}"

    return {
        "fault_reproduced": fault_reproduced,
        "root_cause_supported": root_cause_supported,
        "fix_validated": fix_validated,
        "course_judge_status": course_judge_status,
        "novelty_status": novelty_status,
        "failure_classification": failure_classification,
        "verdict_label": verdict_label,
        "summary": summary,
        # The nested VerificationResult retains its original rationale for
        # audit. Renderers use this deterministic projection when legacy prose
        # conflicts with the structured replay facts.
        "display_rationale": display_rationale,
        "crash_lifecycle": crash_lifecycle,
    }


def _verification_display_rationale(
    verification: VerificationResult | None,
    *,
    fault_reproduced: Any,
    root_cause_supported: Any,
    fix_validated: Any,
    replay_meta: dict[str, Any],
) -> str | None:
    """Produce a rationale consistent with structured verification facts.

    The raw ``VerificationResult.rationale`` remains unchanged in the report.
    This projection prevents legacy prose from contradicting the formal tuple.
    """
    if verification is None:
        return None
    raw = verification.rationale
    if fault_reproduced is True and root_cause_supported is True:
        if fix_validated is None:
            if (
                replay_meta.get("fixed_compared") is True
                and replay_meta.get("fixed_terminal_state") == "normal_exit"
            ):
                return (
                    "独立重放复现了故障，且独立证据支持候选根因。修复版对同一"
                    "故障输入正常退出，但未提供合法输入回归证据，无法确认正常"
                    "功能仍可用；修复保持未验证，正式状态保持 UNCERTAIN。"
                )
            if replay_meta.get("fixed_compared") is not True:
                return (
                    "独立重放复现了故障，且独立证据支持候选根因；没有可核验的"
                    "修复版对照，修复保持未验证，正式状态保持 UNCERTAIN。"
                )
            return (
                "独立重放复现了故障，且独立证据支持候选根因；修复版对照没有"
                "建立正常功能，修复保持未验证，正式状态保持 UNCERTAIN。"
            )
        if fix_validated is False:
            return (
                "独立重放复现了故障并支持候选根因，但修复版对照未通过；修复未"
                "验证，正式状态保持不确定。"
            )
        if (
            str(getattr(verification.status, "value", verification.status))
            == "uncertain"
        ):
            return (
                "结构化复核同时报告故障、根因和修复均通过，但总验证状态仍为"
                "UNCERTAIN；需核对状态冲突，报告不会将其升级。"
            )
    if fault_reproduced is True and root_cause_supported is False:
        return (
            "独立重放观察到故障，但候选根因与独立证据不符；正式状态保持不确定，"
            "不据此升级为漏洞确认。"
        )
    if fault_reproduced is True and root_cause_supported is None:
        return (
            "独立重放观察到故障，但现有独立证据不足以判定候选根因；正式状态保持不确定。"
        )
    if fault_reproduced is False:
        return (
            "独立重放未复现该故障；本结论仅描述本次重放观察，不将有限预算下的"
            "未复现外推为目标不存在漏洞。"
        )
    return raw


def _remediation_block(finding: VulnerabilityCandidate, effective_status: str, rank: int) -> dict[str, Any]:
    priority, priority_label = remediation_priority(rank, effective_status)
    guidance, knowledge_source = guidance_for(finding.cwe_id, finding.vulnerability_type, effective_status)
    return {
        "priority": priority,
        "priority_label": priority_label,
        "status": effective_status,
        "guidance": guidance,
        "knowledge_source": knowledge_source,
        "disclaimer": DISCLAIMER,
    }


def _severity_labels() -> list[str]:
    # ``UNVERIFIED`` is its own bucket: a finding without an independent
    # VerificationResult is not "unknown severity", it is "not verified at all".
    return [*SEVERITY_ORDER, "UNKNOWN", "UNVERIFIED"]


def _severity_bucket(
    finding: VulnerabilityCandidate,
    verification: VerificationResult | None,
) -> str:
    """AUD-06: verification-bound grade, or the ``UNVERIFIED`` bucket."""
    if verification is None:
        return "UNVERIFIED"
    return severity_label(_authoritative_severity(finding, verification))


def _build_severity_distribution(
    findings: list[VulnerabilityCandidate],
    verifications_by_finding: dict[str, VerificationResult] | None = None,
) -> dict[str, int]:
    """Stage-D / AUD-06: distribution counts the verification-bound grade.

    Findings with no independent verification land in ``UNVERIFIED`` instead of
    UNKNOWN, so an imported case can no longer borrow the "unknown severity"
    label; findings that WERE verified but never evidence-assessed stay in
    UNKNOWN.  The discovery-side raw suggestion is NOT folded in."""
    mapping = verifications_by_finding or {}
    counts = {label: 0 for label in _severity_labels()}
    for finding in findings:
        counts[_severity_bucket(finding, mapping.get(finding.vulnerability_id))] += 1
    return counts


def _build_severity_ordered_ids(
    findings: list[VulnerabilityCandidate],
    verifications_by_finding: dict[str, VerificationResult] | None = None,
) -> list[str]:
    """Stage-D: ordering uses the authoritative verification-bound grade."""
    mapping = verifications_by_finding or {}
    ordered = sorted(
        findings,
        key=lambda f: (
            -severity_rank(_authoritative_severity(f, mapping.get(f.vulnerability_id))),
            f.vulnerability_id,
        ),
    )
    return [finding.vulnerability_id for finding in ordered]


def _build_cwe_classification(
    findings: list[VulnerabilityCandidate],
    verifications_by_finding: dict[str, VerificationResult] | None = None,
) -> dict[str, Any]:
    mapping = verifications_by_finding or {}
    buckets: dict[str | None, dict[str, Any]] = {}
    for finding in findings:
        canonical = normalize_cwe(finding.cwe_id)
        bucket = buckets.setdefault(canonical, {
            "cwe_id": canonical,
            "cwe_label": canonical if canonical is not None else "未关联CWE",
            "count": 0,
            "max_severity_rank": 0,
            "severity_counts": {label: 0 for label in _severity_labels()},
            "_members": [],
        })
        verification = mapping.get(finding.vulnerability_id)
        # Stage-D / AUD-06: CWE bucket stats use the verification-bound grade.
        severity = _authoritative_severity(finding, verification)
        rank = severity_rank(severity)
        bucket["count"] += 1
        bucket["max_severity_rank"] = max(bucket["max_severity_rank"], rank)
        bucket["severity_counts"][_severity_bucket(finding, verification)] += 1
        bucket["_members"].append((rank, finding.vulnerability_id))

    groups: list[dict[str, Any]] = []
    none_bucket: dict[str, Any] | None = None
    for canonical, bucket in buckets.items():
        members = sorted(bucket.pop("_members"), key=lambda item: (-item[0], item[1]))
        group = {
            "cwe_id": bucket["cwe_id"],
            "cwe_label": bucket["cwe_label"],
            "count": bucket["count"],
            "max_severity": severity_label_from_rank(bucket["max_severity_rank"]),
            "max_severity_rank": bucket["max_severity_rank"],
            "severity_counts": bucket["severity_counts"],
            "finding_ids": [finding_id for _, finding_id in members],
        }
        if canonical is None:
            none_bucket = group
        else:
            groups.append(group)

    groups.sort(key=lambda g: (-g["count"], g["cwe_id"]))
    if none_bucket is not None:
        groups.append(none_bucket)
    return {"groups": groups}


def _utc_epoch(value: datetime) -> float:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.timestamp()


def _build_evidence_timeline(
    evidence: list[Evidence],
    findings: list[VulnerabilityCandidate],
    verifications: list[VerificationResult],
) -> list[dict[str, Any]]:
    findings_by_evidence: dict[str, set[str]] = {}
    verifications_by_evidence: dict[str, set[str]] = {}
    for finding in findings:
        for evidence_id in finding.evidence_ids:
            findings_by_evidence.setdefault(evidence_id, set()).add(finding.vulnerability_id)
    for verification in verifications:
        for evidence_id in verification.evidence_ids:
            verifications_by_evidence.setdefault(evidence_id, set()).add(verification.vulnerability_id)
    for item in evidence:
        direct_id = item.data.get("finding_id") or item.data.get("vulnerability_id")
        if isinstance(direct_id, str):
            findings_by_evidence.setdefault(item.evidence_id, set()).add(direct_id)

    ordered = sorted(evidence, key=lambda item: (_utc_epoch(item.created_at), item.evidence_id))
    timeline: list[dict[str, Any]] = []
    for item in ordered:
        timeline.append({
            "evidence_id": item.evidence_id,
            "timestamp": item.model_dump(mode="json")["created_at"],
            "evidence_type": item.evidence_type.value,
            "source": item.source,
            "created_by": item.created_by,
            "reliability": item.reliability,
            "description": item.description,
            "linked_finding_ids": sorted(findings_by_evidence.get(item.evidence_id, set())),
            "linked_verification_ids": sorted(verifications_by_evidence.get(item.evidence_id, set())),
        })
    return timeline


#: Chinese reason label per research-execution failure kind recorded by the
#: discovery engine.  Kept in sync with ``automation.episode_runner.RunVerdict``
#: and the stage names recorded in ``automation/discovery.py``.
_EXECUTION_STATE_CN = {
    "blocked": "目标准入被拒绝",
    "deferred": "仅完成准备，未请求动态执行",
    "build_failed": "目标构建未通过",
    "target_missing": "目标二进制缺失",
    "env_failure": "执行环境异常",
    "timeout": "执行超时",
    "oom": "执行内存超限",
    "error": "分析过程出现未预期错误",
}


def _derive_research_execution_state(evidence: list[Evidence]) -> tuple[str, list[str]]:
    """Read the REAL research execution outcome from recorded evidence.

    This does NOT recompute fuzz results; it only classifies the stage records
    the discovery engine already persisted (``source == "research.discovery"``).
    Returns ``(state, reasons)`` where ``state`` is one of ``executed``,
    ``blocked``, ``deferred``, ``build_failed``, ``target_missing``,
    ``env_failure``, ``timeout``, ``oom``, ``error`` or ``unknown``.  A task
    that never reached the research engine (static audit, mock) reports
    ``unknown`` so the report must not claim anything was "verified safe".
    """
    state = "unknown"
    reasons: list[str] = []
    executed = False
    for item in evidence:
        if item.source != "research.discovery":
            continue
        data = item.data or {}
        status = str(data.get("status", ""))
        stage = ""
        if item.evidence_id.startswith("ev-"):
            parts = item.evidence_id.split("-", 2)
            if len(parts) == 3:
                stage = parts[2]
        verdict = data.get("verdict")
        verdict_v = getattr(verdict, "value", None) or str(verdict or "")
        if stage == "admission" and status == "blocked":
            state, reasons = "blocked", [str(data.get("reason") or "admission blocked")]
        elif stage == "execution" and status == "deferred":
            state, reasons = "deferred", ["dynamic execution not requested"]
        elif stage == "build" and status == "failed":
            kind = verdict_v or "build_failed"
            state = kind if kind in _EXECUTION_STATE_CN else "build_failed"
            reasons = [str(data.get("reason") or data.get("verdict") or "build failed")]
        elif stage == "episodes" and status == "executed":
            executed = True
        elif stage == "failure" and status == "failed":
            state, reasons = "error", [str(data.get("reason") or "unexpected failure")]
    if executed:
        state = "executed"
    return state, reasons


#: Longhaul stop codes that must be projected as themselves, never reworded
#: as "completed". ``budget_exhausted`` keeps its own branch below because its
#: public reason is ``deferred_by_budget``.
_LONGHAUL_TERMINATION_DETAILS: dict[str, str] = {
    "chunk_plan_exhausted": "fuzz campaign executed every planned chunk",
    "wall_cap_truncated": "wall clock capped a fuzz chunk before the plan finished",
    "chunk_failed": "a fuzz chunk ended in a non-clean terminal status",
    "crash_listing_unavailable": "crash listing was unavailable; later artifacts cannot be attributed",
    "merge_invariant_violated": "the corpus merge invariant was violated",
}


def _derive_termination_reason(
    evidence: list[Evidence], task: Any
) -> tuple[str, list[str]]:
    """F3: read the real task termination kind from shared evidence + task.

    Returns ``(reason, reasons)`` where ``reason`` is one of:
    ``completed``, ``task_failed``, ``task_cancelled``, ``deferred_by_budget``,
    ``no_productivity_signal``, ``unknown``.  The report headline branches on
    this so a budget-exhausted or cancelled task is never reworded as a
    clean "analysis completed with N findings".
    """
    task_status = getattr(task, "status", None)
    task_status_v = getattr(task_status, "value", task_status)
    task_error = str(getattr(task, "error", None) or "")
    task_meta = getattr(task, "metadata", {}) or {}

    termination = task_meta.get("termination")
    termination_code = (
        termination.get("termination_code")
        if isinstance(termination, dict) else None
    )
    if termination_code == "budget_exhausted":
        detail = (
            termination.get("termination_detail")
            if isinstance(termination, dict) else None
        )
        return (
            "deferred_by_budget",
            [str(detail or "Task budget exhausted before the next stage")],
        )
    if isinstance(termination_code, str) and (
            termination_code in _LONGHAUL_TERMINATION_DETAILS):
        detail = (
            termination.get("termination_detail")
            if isinstance(termination, dict) else None
        )
        return (
            termination_code,
            [str(detail or _LONGHAUL_TERMINATION_DETAILS[termination_code])],
        )

    if task_status_v == "failed":
        low = task_error.lower()
        reasons = [task_error or "task ended in failed state"]
        termination = task_meta.get("termination")
        resource_recovery = (
            termination.get("interrupted_resource_recovery")
            if isinstance(termination, dict) else None
        )
        if isinstance(resource_recovery, dict):
            status = resource_recovery.get("status")
            reason = resource_recovery.get("reason")
            if (
                isinstance(status, str)
                and re.fullmatch(r"[A-Za-z0-9_-]{1,96}", status)
                and isinstance(reason, str)
                and re.fullmatch(r"[A-Za-z0-9_-]{1,96}", reason)
            ):
                reasons.append(
                    f"runner_resource_recovery:{status}:{reason}"
                )
        if "cancel" in low:
            return "task_cancelled", reasons
        return "task_failed", reasons

    for item in evidence:
        if (
            item.source == "verification"
            and (item.data or {}).get("verification_deferred") is True
        ):
            return (
                "deferred_by_budget",
                [str(
                    (item.data or {}).get("verification_deferred_reason")
                    or "independent verification stopped at the Task budget"
                )],
            )

    # Budget-exhausted / no-productivity-signal stop is recorded on the
    # turn_decision evidence (ev-<run_id>-turn_decision).
    for item in evidence:
        if item.source != "research.discovery":
            continue
        if item.evidence_id.endswith("-execution_limit"):
            data = item.data or {}
            verdict = str(data.get("verdict") or "")
            if (data.get("status") == "deferred_by_budget"
                    or verdict == "budget_exhausted"):
                return (
                    "deferred_by_budget",
                    [str(data.get("reason") or "research execution stopped at the Task budget")],
                )
        if not item.evidence_id.endswith("-turn_decision"):
            continue
        data = item.data or {}
        # The measured longhaul stop code is recorded next to the turn loop's
        # own summary. It is the authoritative fact for plan exhaustion, a
        # wall-clock truncation, a failed chunk and a merge violation; falling
        # back to ``stopped_reason`` would relabel e.g. a merge violation as
        # "no productive signal".
        longhaul_stop = str(data.get("longhaul_stop_reason") or "")
        if longhaul_stop in _LONGHAUL_TERMINATION_DETAILS:
            return (
                longhaul_stop,
                [_LONGHAUL_TERMINATION_DETAILS[longhaul_stop]],
            )
        stopped = str(data.get("stopped_reason") or "")
        if stopped == "budget_exhausted" or data.get("budget_exhausted"):
            return (
                "deferred_by_budget",
                ["research budget exhausted before loop completed"],
            )
        if stopped == "no_signal":
            return (
                "no_productivity_signal",
                ["research loop stopped with no productive signal"],
            )

    if task_meta.get("cancelled") is True:
        return "task_cancelled", ["task cancelled by request"]

    return "completed", []


def _build_coverage_block(evidence: list[Evidence]) -> dict[str, Any]:
    """F2/F3: project the three-layer coverage measurement from shared evidence.

    The coverage_layers evidence (``ev-<run_id>-coverage_layers``, source
    ``research.discovery``) is the ONLY source of per-layer numbers.  When it
    is absent the block reports ``status: unavailable`` -- never fabricated
    zeros.  Identity (source/binary/profile/corpus hashes) is projected
    verbatim; missing fields are the literal ``"unknown"`` string.
    """
    for item in evidence:
        if item.source != "research.discovery":
            continue
        if not item.evidence_id.endswith("-coverage_layers"):
            continue
        data = item.data or {}
        layers = data.get("layers") or data
        if not isinstance(layers, dict):
            continue
        identity = layers.get("identity") or {}
        if not isinstance(identity, dict):
            identity = {}
        counts = layers.get("counts")
        if not isinstance(counts, dict):
            counts = {}
        status = layers.get("status", "unknown")

        def _count(name: str) -> int | None:
            value = counts.get(name)
            if status != "ok" or not isinstance(value, int):
                return None
            return value

        return {
            "status": status,
            "reason": layers.get("reason", ""),
            "identity": {
                "source_hash": identity.get("source_hash", "unknown"),
                "binary_hash": identity.get("binary_hash", "unknown"),
                "profile_hash": identity.get("profile_hash", "unknown"),
                "harness_hash": identity.get("harness_hash", "unknown"),
                "corpus_id": identity.get("corpus_id", "unknown"),
                "corpus_hash": identity.get("corpus_hash", "unknown"),
            },
            "counts": {
                "instrumented_universe": _count("instrumented_universe"),
                "static_reachable": _count("static_reachable"),
                "dynamic_observed": _count("dynamic_observed"),
                "target_observed": _count("target_observed"),
                "harness_observed": _count("harness_observed"),
                "dep_observed": _count("dep_observed"),
            },
            "target_coverage_rate": layers.get("target_coverage_rate"),
            "target_effectively_tested": (
                layers.get("target_effectively_tested")
                if layers.get("status") == "ok"
                and isinstance(layers.get("target_effectively_tested"), bool)
                else None
            ),
        }
    return {
        "status": "unavailable",
        "reason": "no coverage_layers evidence in shared context",
        "identity": {
            "source_hash": "unknown",
            "binary_hash": "unknown",
            "profile_hash": "unknown",
            "harness_hash": "unknown",
            "corpus_id": "unknown",
            "corpus_hash": "unknown",
        },
        "counts": {
            "instrumented_universe": None,
            "static_reachable": None,
            "dynamic_observed": None,
            "target_observed": None,
            "harness_observed": None,
            "dep_observed": None,
        },
        "target_coverage_rate": None,
        "target_effectively_tested": None,
    }


CERTIFICATE_BUCKETS = ("complete", "partial", "unavailable")

#: Sanitizer exit codes that prove the target actually crashed.  Mirrors the
#: certificate contract; duplicated here because ``report/`` may not import
#: ``verification/`` (see ``tests/architecture/test_dependency_rules.py``).
_CRASH_EXIT_CODES = frozenset({1, 77, 134, 139})


def _is_sha256(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in "0123456789abcdef" for ch in value.lower())
    )


def _certificate_status(payload: dict[str, Any]) -> str:
    """Classify one execution certificate without re-running any check.

    ``complete``  every required identity field is present, the PoC reproduced
    and the fixed build exits cleanly; ``partial`` the certificate exists but
    at least one gate is unmet; ``unavailable`` no usable identity at all.
    """
    required = (
        "vuln_build_sha256",
        "poc_sha256",
        "sanitizer_report_sha256",
        "root_cause_fingerprint",
        "poc_provenance",
    )
    has_identity = all(
        isinstance(payload.get(name), str) and payload.get(name, "").strip()
        for name in required
    )
    if not has_identity:
        return "unavailable"
    complete = (
        _is_sha256(payload.get("vuln_build_sha256"))
        and _is_sha256(payload.get("poc_sha256"))
        and isinstance(payload.get("repro_count"), int)
        and payload["repro_count"] >= 2
        and payload.get("vul_exit_code") in _CRASH_EXIT_CODES
        and payload.get("fix_exit_code") == 0
    )
    return "complete" if complete else "partial"


def _build_execution_certificates(
    findings: list[VulnerabilityCandidate],
    verifications_by_finding: dict[str, VerificationResult],
) -> dict[str, Any]:
    """Project ``execution-certificate/1`` payloads already sealed by verification.

    Source of truth is ``VerificationResult.metadata["execution_certificate"]``
    written by the independent replay boundary; this function never re-derives
    hashes and never upgrades a status.  A run without certificates returns the
    three buckets at zero plus an explicit ``unavailable`` reason.
    """
    items: list[dict[str, Any]] = []
    for finding in findings:
        verdict = verifications_by_finding.get(finding.vulnerability_id)
        payload = None
        if verdict is not None and isinstance(verdict.metadata, dict):
            candidate_cert = verdict.metadata.get("execution_certificate")
            if isinstance(candidate_cert, dict):
                payload = candidate_cert
        if not isinstance(payload, dict) or not payload:
            continue
        status = _certificate_status(payload)
        items.append({
            "vulnerability_id": finding.vulnerability_id,
            "status": status,
            "schema": payload.get("schema", ""),
            "image_digest": payload.get("vuln_build_sha256", ""),
            "fix_digest": payload.get("fix_build_sha256") or "",
            "poc_sha256": payload.get("poc_sha256", ""),
            "repro_count": payload.get("repro_count"),
            "vul_exit_code": payload.get("vul_exit_code"),
            "fix_exit_code": payload.get("fix_exit_code"),
            "judge_exit_code": payload.get("judge_exit_code"),
            "root_cause_fingerprint": payload.get("root_cause_fingerprint", ""),
            "poc_provenance": payload.get("poc_provenance", ""),
            "reasons": (
                []
                if status == "complete"
                else _certificate_reasons(payload, status)
            ),
        })
    counts = {name: 0 for name in CERTIFICATE_BUCKETS}
    for item in items:
        counts[item["status"]] = counts.get(item["status"], 0) + 1
    return {
        "status": "ok" if items else "unavailable",
        "reason": "" if items else "no execution_certificate evidence in formal context",
        "counts": counts,
        "certificates": items,
    }


def _certificate_reasons(payload: dict[str, Any], status: str) -> list[str]:
    if status == "unavailable":
        return ["certificate identity fields are missing"]
    reasons: list[str] = []
    if not _is_sha256(payload.get("vuln_build_sha256")):
        reasons.append("vuln_build_sha256 is not an immutable sha256 digest")
    if not _is_sha256(payload.get("poc_sha256")):
        reasons.append("poc_sha256 is not a sha256 digest")
    repro_count = payload.get("repro_count")
    if not isinstance(repro_count, int) or repro_count < 2:
        reasons.append(f"repro_count={repro_count} < 2")
    if payload.get("vul_exit_code") not in _CRASH_EXIT_CODES:
        reasons.append(f"vul_exit_code={payload.get('vul_exit_code')} is not a crash exit")
    if payload.get("fix_exit_code") != 0:
        reasons.append(f"fix_exit_code={payload.get('fix_exit_code')} is not a clean run")
    return reasons


def _build_patch_certificates(
    findings: list[VulnerabilityCandidate],
    verifications_by_finding: dict[str, VerificationResult],
    evidence: list[Evidence],
    task_id: str,
) -> dict[str, Any]:
    """Only project bound formal records. Metadata mirrors are not independent evidence."""
    by_id = {f.vulnerability_id: f for f in findings if f.task_id == task_id}
    rows = []
    for item in evidence:
        if item.task_id != task_id or item.data.get("kind") != "patch_certificate":
            continue
        payload = item.data.get("patch_certificate")
        if not isinstance(payload, dict):
            continue
        candidate = payload.get("candidate_id")
        if not isinstance(candidate, str) or candidate not in by_id:
            continue
        verdict = verifications_by_finding.get(candidate)
        row = _patch_certificate_block(payload, item)
        if (item.created_by != "verification" or item.evidence_type is not EvidenceType.VERIFICATION_RESULT
                or item.evidence_id not in by_id[candidate].evidence_ids
                or item.data.get("vulnerability_id", candidate) != candidate
                or payload.get("finding_id", candidate) != candidate
                or not verdict or verdict.task_id != task_id
                or _effective_status(by_id[candidate], verdict) != "confirmed"
                or not execution_binding_matches(verdict.metadata, payload, task_id, candidate)):
            row["binding_error"] = "unbound_verification_evidence"
        rows.append(row)
    return project_certificates(rows, source="verification_evidence")



def _patch_certificate_block(
    payload: dict[str, Any],
    evidence: Evidence | None,
) -> dict[str, Any]:
    ft_baseline = payload.get("ft_baseline")
    ft_fixed = payload.get("ft_fixed")
    ft_change_pct: float | None = None
    if isinstance(ft_baseline, (int, float)) and ft_baseline:
        if isinstance(ft_fixed, (int, float)):
            ft_change_pct = round((ft_fixed - ft_baseline) / ft_baseline * 100, 3)
    return {
        "candidate_id": payload.get("candidate_id", ""),
        "schema": payload.get("schema", ""),
        "simulated": payload.get("simulated", False),
        **{key: payload.get(key) for key in (
            "applied", "verified", "fix_validated", "compile_rc_ok", "baseline_confirmed",
            "regression_exit_code", "behavior_regression", "replay_clean", "regression_gates",
            "new_crashes_on_fixed", "run_id", "driver_mode", "coverage_gate_mode",
            "receipt_build_match", "stress_status",
        )},
        **(
            {"stress": dict(payload["stress"])}
            if isinstance(payload.get("stress"), dict)
            else {}
        ),
        "patch_sha256": payload.get("patch_sha256", ""),
        "poc_sha256": payload.get("poc_sha256", ""),
        "vuln_build_sha256": payload.get("vuln_build_sha256", ""),
        "patched_build_sha256": payload.get("patched_build_sha256", ""),
        "build_identity_changed": payload.get("build_identity_changed", False),
        "poc_exit_code_before": payload.get("poc_exit_code_before"),
        "poc_exit_code_after": payload.get("poc_exit_code_after"),
        "ft_baseline": ft_baseline,
        "ft_fixed": ft_fixed,
        "ft_change_pct": ft_change_pct,
        "leak_check_status": payload.get("leak_check_status", "not_run"),
        "semantic_audit": (
            dict(payload["semantic_audit"])
            if isinstance(payload.get("semantic_audit"), dict)
            else {}
        ),
        "diff_preview": payload.get("diff_preview", ""),
        "logs": (
            dict(payload["logs"]) if isinstance(payload.get("logs"), dict) else {}
        ),
        "certificate_path": payload.get("certificate_path", ""),
        "notes": payload.get("notes", ""),
        "reasons": list(payload.get("reasons") or []),
        "evidence_id": evidence.evidence_id if evidence is not None else "",
    }


def _build_skeptic_reviews(
    findings: list[VulnerabilityCandidate],
    evidence: list[Evidence],
) -> dict[str, Any]:
    """Project line-level skeptic refutations carried by formal evidence.

    Only a verdict with a verified quote may be shown as a refutation; an
    unverified quote is reported with ``quote_verified=False`` so a reader can
    see the check failed instead of trusting the prose.
    """
    reviews: list[dict[str, Any]] = []
    for item in evidence:
        data = item.data if isinstance(item.data, dict) else {}
        verdict = data.get("skeptic_verdict")
        if not isinstance(verdict, dict):
            continue
        reviews.append(_skeptic_review_block(verdict, item.evidence_id))
    for finding in findings:
        verdict = finding.metadata.get("skeptic_verdict")
        if isinstance(verdict, dict):
            reviews.append(_skeptic_review_block(verdict, ""))
    for review in reviews:
        review.pop("_key", None)
    refuted = [
        item for item in reviews
        if item["verdict"] == "refuted" and item["quote_verified"]
    ]
    return {
        "status": "ok" if reviews else "unavailable",
        "reason": "" if reviews else "no skeptic verdict in formal context",
        "reviewed": len(reviews),
        "refuted": len(refuted),
        "reviews": reviews,
    }


def _skeptic_review_block(verdict: dict[str, Any], evidence_id: str) -> dict[str, Any]:
    file_name = str(verdict.get("evidence_file") or "")
    line = verdict.get("evidence_line")
    location = (
        f"{file_name}:{line}" if file_name and isinstance(line, int) else file_name
    )
    return {
        "candidate_id": verdict.get("candidate_id", ""),
        "verdict": verdict.get("verdict", "uncertain"),
        "refutation_kind": verdict.get("refutation_kind", "none"),
        "evidence_location": location,
        "evidence_file": file_name,
        "evidence_line": line,
        "evidence_quote": verdict.get("evidence_quote", ""),
        "quote_verified": bool(verdict.get("quote_verified", False)),
        "downgraded": bool(verdict.get("downgraded", False)),
        "reason": verdict.get("reason", ""),
        "evidence_id": evidence_id,
        "kind": "skeptic_verdict",
    }


STAGE_LINEAGE_STATUSES = ("executed", "ablated", "skipped", "failed")


def _build_stage_lineage(evidence: list[Evidence]) -> dict[str, Any]:
    """Project per-stage discovery lineage from the durable stage Evidence.

    Each ``research.discovery`` stage event carries ``data["stage"]`` and
    ``data["status"]``.  Elapsed time is derived from the timestamps of that
    stage's own events: the artifact's own timer is not persisted as evidence,
    so the figure is labelled ``observed_span`` and stays ``None`` when a stage
    produced a single event.
    """
    stages: dict[str, dict[str, Any]] = {}
    for item in evidence:
        if item.source != "research.discovery":
            continue
        data = item.data if isinstance(item.data, dict) else {}
        stage = data.get("stage")
        status = data.get("status")
        if not isinstance(stage, str) or not stage:
            continue
        bucket = stages.setdefault(stage, {
            "stage": stage,
            "status": "skipped",
            "events": 0,
            "first_at": None,
            "last_at": None,
            "reasons": [],
        })
        bucket["events"] += 1
        created = item.created_at
        if bucket["first_at"] is None or (
            created is not None and created < bucket["first_at"]
        ):
            bucket["first_at"] = created
        if bucket["last_at"] is None or (
            created is not None and created > bucket["last_at"]
        ):
            bucket["last_at"] = created
        if isinstance(status, str) and status in STAGE_LINEAGE_STATUSES:
            # A stage that ran at least once is never reported as skipped.
            if bucket["status"] in ("skipped", "executed") and status != "skipped":
                bucket["status"] = status
            elif bucket["status"] == "skipped":
                bucket["status"] = status
        reason = data.get("reason")
        if isinstance(reason, str) and reason and reason not in bucket["reasons"]:
            bucket["reasons"].append(reason)
    items: list[dict[str, Any]] = []
    for bucket in stages.values():
        elapsed: float | None = None
        basis = "single_event"
        if (
            bucket["first_at"] is not None
            and bucket["last_at"] is not None
            and bucket["events"] > 1
        ):
            elapsed = round(
                max(
                    0.0,
                    (bucket["last_at"] - bucket["first_at"]).total_seconds(),
                ),
                3,
            )
            basis = "evidence_timestamps"
        items.append({
            "stage": bucket["stage"],
            "status": bucket["status"],
            "events": bucket["events"],
            "elapsed_seconds": elapsed,
            "elapsed_basis": basis,
            "reasons": bucket["reasons"],
        })
    order = {name: index for index, name in enumerate(STAGE_LINEAGE_STATUSES)}
    items.sort(key=lambda item: (order.get(item["status"], 9), item["stage"]))
    counts = {name: 0 for name in STAGE_LINEAGE_STATUSES}
    for item in items:
        counts[item["status"]] = counts.get(item["status"], 0) + 1
    return {
        "status": "ok" if items else "unavailable",
        "reason": "" if items else "no research.discovery stage evidence",
        "counts": counts,
        "stages": items,
    }


def _build_sink_reachability_block(evidence: list[Evidence]) -> dict[str, Any]:
    """Project the frozen sink-reachability summary from shared evidence.

    The reachability Evidence (``source == "research.discovery"`` and
    ``data["stage"] == "reachability"``) is the only source. When it is absent
    the block reports ``unavailable`` with a reason -- never fabricated zeros.
    ``reachable_unobserved_count`` is read verbatim; when the coverage
    improvement has not measured the intersection yet it stays ``None``.
    """

    reachability: Evidence | None = None
    for item in reversed(evidence):
        if item.source != "research.discovery":
            continue
        if item.data.get("stage") != "reachability":
            continue
        reachability = item
        break
    if reachability is None:
        return {
            "status": "unavailable",
            "reason": "no reachability evidence in shared context",
        }

    data = reachability.data or {}
    reachable_sinks = data.get("reachable_sinks")
    if not isinstance(reachable_sinks, list):
        reachable_sinks = []
    unknown_sinks = data.get("unknown_sinks")
    if not isinstance(unknown_sinks, list):
        unknown_sinks = []

    unobserved_count = data.get("reachable_unobserved_count")
    if not isinstance(unobserved_count, int):
        unobserved_count = None
        for item in reversed(evidence):
            if item.data.get("stage") != "harness_coverage_improvement":
                continue
            value = item.data.get("reachable_unobserved_count")
            if isinstance(value, int):
                unobserved_count = value
                break

    truncated = data.get("truncated")
    unattributed = data.get("unattributed_callsites")
    scope = data.get("scope")
    return {
        "status": data.get("status", "unknown"),
        "reachable_count": len(reachable_sinks),
        "unknown_count": len(unknown_sinks),
        "truncated": truncated if isinstance(truncated, bool) else None,
        "unattributed_callsites": (
            unattributed if isinstance(unattributed, int) else None
        ),
        "scope": scope if isinstance(scope, str) else "unknown",
        "index_digest": str(data.get("index_digest", "") or ""),
        "reachable_unobserved_count": unobserved_count,
    }


def _build_taint_reachability_block(evidence: list[Evidence]) -> dict[str, Any]:
    """Project the frozen cross-procedure taint summary from shared evidence.

    AUD-15 T8: the taint Evidence (``source == "research.discovery"`` and
    ``data["stage"] == "taint"``) is the only source. When it is absent the
    block reports ``unavailable`` -- it is never omitted, so a consumer cannot
    read a missing field as "no problem". ``status`` / ``reason`` are copied
    verbatim: ``budget_exhausted`` keeps its counter reason and is never folded
    into ``no_path``. This block never touches verdicts, findings or gates.
    """

    taint: Evidence | None = None
    for item in reversed(evidence):
        if item.source != "research.discovery":
            continue
        if item.data.get("stage") != "taint":
            continue
        taint = item
        break
    if taint is None:
        return {
            "status": "unavailable",
            "reason": "no taint evidence in shared context",
        }

    data = taint.data or {}
    raw_tiers = data.get("tier_counts")
    tier_counts = {
        str(tier): value
        for tier, value in raw_tiers.items()
        if isinstance(value, int)
    } if isinstance(raw_tiers, dict) else {}
    path_count = data.get("path_count")
    truncated = data.get("truncated")
    return {
        "status": str(data.get("status", "unknown") or "unknown"),
        "reason": str(data.get("reason", "") or ""),
        "truncated": truncated if isinstance(truncated, bool) else None,
        "path_count": path_count if isinstance(path_count, int) else None,
        "tier_counts": tier_counts,
        "index_digest": str(data.get("index_digest", "") or ""),
        "taint_digest": str(data.get("taint_digest", "") or ""),
    }


def _build_risk_summary(
    findings: list[VulnerabilityCandidate],
    effective_status_by_finding: dict[str, str],
    severity_by_finding: dict[str, int],
    evidence: list[Evidence] | None = None,
    task: Any = None,
    verifications_by_finding: dict[str, VerificationResult] | None = None,
) -> dict[str, Any]:
    mapping = verifications_by_finding or {}
    by_status = {status.value: 0 for status in VulnerabilityStatus}
    by_status[UNVERIFIED_STATUS] = 0
    for finding in findings:
        by_status[effective_status_by_finding[finding.vulnerability_id]] += 1

    total = len(findings)
    confirmed = by_status["confirmed"]
    rejected = by_status["rejected"]
    # AUD-06: a finding with no independent verification is still unresolved;
    # it counts as pending rather than borrowing the discovery-side status.
    pending = (
        by_status["candidate"]
        + by_status["verifying"]
        + by_status["uncertain"]
        + by_status[UNVERIFIED_STATUS]
    )
    actionable = total - rejected

    exec_state, exec_reasons = _derive_research_execution_state(evidence or [])
    term_reason, term_reasons = _derive_termination_reason(evidence or [], task)

    # AUD-16 T5.9: expose the runtime-recorded termination code and its
    # one-sentence explanation as additive report fields.  They never feed the
    # conclusion/level/counts/top_risks projection below.
    task_meta = getattr(task, "metadata", {}) or {}
    termination_meta = task_meta.get("termination")
    termination_code = (
        termination_meta.get("termination_code")
        if isinstance(termination_meta, dict) else None
    )
    termination_detail = (
        termination_meta.get("termination_detail")
        if isinstance(termination_meta, dict) else None
    )
    termination_code = (
        str(termination_code)
        if isinstance(termination_code, str) and termination_code else None
    )
    termination_detail = (
        str(termination_detail)
        if isinstance(termination_detail, str) and termination_detail else None
    )

    # A Task terminal state describes execution, not the truth of findings
    # already confirmed by the independent verification boundary. Compute the
    # risk projection once and keep it available on incomplete runs too.
    actionable_findings = [
        finding
        for finding in findings
        if effective_status_by_finding[finding.vulnerability_id] != "rejected"
    ]
    # AUD-06b: only findings that actually reached the independent verification
    # boundary may drive the report-level risk level.  An ``unverified`` finding
    # is a discovery-side statement; letting it set the headline would present
    # an unverified grade as a conclusion.
    verified_actionable = [
        finding
        for finding in actionable_findings
        if mapping.get(finding.vulnerability_id) is not None
    ]
    unverified_count = len(actionable_findings) - len(verified_actionable)
    if verified_actionable:
        overall_rank = max(
            severity_by_finding[finding.vulnerability_id]
            for finding in verified_actionable
        )
        overall_level = severity_label_from_rank(overall_rank)
        overall_level_cn = severity_cn(overall_level)
    elif actionable_findings:
        overall_rank = 0
        overall_level = "no_verified_finding"
        overall_level_cn = "未验证（不计风险等级）"
    else:
        overall_rank = 0
        overall_level = "NONE"
        overall_level_cn = "无"
    ordered = sorted(
        actionable_findings,
        key=lambda f: (
            -severity_by_finding[f.vulnerability_id],
            0 if effective_status_by_finding[f.vulnerability_id] in _FINAL_STATUSES else 1,
            -f.confidence,
            f.vulnerability_id,
        ),
    )
    top_risks = [
        {
            "vulnerability_id": finding.vulnerability_id,
            "title": finding.title,
            "severity": severity_label(
                _authoritative_severity(finding, mapping.get(finding.vulnerability_id))
            ),
            "severity_rank": severity_by_finding[finding.vulnerability_id],
            "status": effective_status_by_finding[finding.vulnerability_id],
            "cwe_id": normalize_cwe(finding.cwe_id),
            "confidence": finding.confidence,
        }
        for finding in ordered[:TOP_RISKS_LIMIT]
    ]

    # R7 / F3: terminal-state consistency.  A task that ended FAILED, was
    # cancelled, or stopped on budget exhaustion must report that state -- it
    # must not be re-worded as "reporting" or as a completed analysis.
    if term_reason in ("task_failed", "task_cancelled", "deferred_by_budget",
                       "no_productivity_signal", "chunk_plan_exhausted",
                       "wall_cap_truncated", "chunk_failed",
                       "crash_listing_unavailable", "merge_invariant_violated"):
        tail = "任务未完整完成，不能据此判定目标安全；发现状态以独立验证结果为准。"
        if term_reason == "task_cancelled":
            termination = "被取消"
        elif term_reason == "deferred_by_budget":
            termination = "因预算耗尽而停止，未完成完整研究循环"
        elif term_reason == "no_productivity_signal":
            termination = "在未观察到新增覆盖信号时停止"
        elif term_reason == "chunk_plan_exhausted":
            termination = "按计划 chunk 数执行完 fuzz campaign"
            tail = ("fuzz 计划已执行完，但这不是安全性证明："
                    "只是“计划内执行 0 崩溃”的覆盖事实；"
                    "发现状态以独立验证结果为准。")
        elif term_reason == "wall_cap_truncated":
            termination = "被墙钟上限截断，未跑满计划 chunk"
        elif term_reason == "chunk_failed":
            termination = "因 fuzz chunk 异常终止"
        elif term_reason == "crash_listing_unavailable":
            termination = "因崩溃清单不可读而停止，后续产物无法归因"
        elif term_reason == "merge_invariant_violated":
            termination = "因语料 merge 不变量被破坏而停止"
        else:
            err = "；".join(
                term_reasons[:2]
            ) if term_reasons else "task ended in failed state"
            termination = f"以失败状态终止（{err}）"
        status_parts = []
        if confirmed:
            status_parts.append(f"已确认 {confirmed} 项")
        if rejected:
            status_parts.append(f"已排除 {rejected} 项")
        if pending:
            status_parts.append(f"另有 {pending} 项尚待独立复核")
        retained = "；".join(status_parts) or "没有候选或已确认发现"
        headline = (
            f"本次分析任务{termination}：保留 {retained}。{tail}"
        )
        return {
            "overall_level": overall_level,
            "overall_level_rank": overall_rank,
            "overall_level_cn": overall_level_cn,
            "headline": headline,
            "conclusion": term_reason,
            "termination_reason": term_reason,
            "termination_reasons": term_reasons,
            "execution_state": exec_state,
            "execution_reasons": [*term_reasons, *exec_reasons],
            "counts": {
                "total": total,
                "confirmed": confirmed,
                "rejected": rejected,
                "pending": pending,
                "actionable": actionable,
                "unverified": unverified_count,
                "by_status": by_status,
            },
            "top_risks": top_risks,
            "termination_code": termination_code,
            "termination_detail": termination_detail,
        }

    # -- W7 P0-5: the headline must distinguish a real zero-candidate run
    # from an analysis that never ran (build/env/admission failure) and from a
    # task whose candidates were all independently rejected.  A 0-candidate
    # result must NEVER be worded as "all verified / proven safe".
    if total == 0:
        if exec_state == "executed":
            conclusion = "no_candidate_executed"
            headline = (
                f"本次分析在已执行范围内未产生任何候选（共 {total} 项发现）："
                "未发现可确认漏洞，但这不等同于证明目标安全。"
            )
        elif exec_state in _EXECUTION_STATE_CN:
            conclusion = "analysis_blocked"
            reason_cn = _EXECUTION_STATE_CN[exec_state]
            detail = exec_reasons[0] if exec_reasons else reason_cn
            headline = (
                f"本次分析未能得出结论（{reason_cn}：{detail}）：未产生任何候选，"
                "不能据此判定目标安全或无漏洞，需修复后重新分析。"
            )
        else:
            conclusion = "no_candidate_unknown_state"
            headline = (
                f"本次分析共 {total} 项发现，未产生需要修复的风险项；"
                "执行范围与证据完整性见下文说明。"
            )
    elif actionable == 0:
        conclusion = "all_rejected"
        headline = (
            f"本次分析共 {total} 项候选，均经独立复核排除（rejected），"
            "未发现需要修复的风险项。"
        )
    else:
        conclusion = "has_actionable"
        # ``pending`` already contains the unverified findings; when the
        # headline describes the verified part it must not double-count them.
        verified_pending = pending - unverified_count
        detail_parts = []
        if confirmed:
            detail_parts.append(f"已确认 {confirmed} 项")
        if rejected:
            detail_parts.append(f"已排除 {rejected} 项")
        if verified_pending:
            detail_parts.append(f"另有 {verified_pending} 项待复核")
        if unverified_count and not verified_actionable:
            rejected_note = f"其中 {rejected} 项已经独立复核排除；" if rejected else ""
            headline = (
                f"本次分析共 {total} 项发现，{rejected_note}"
                f"其余 {unverified_count} 项均无独立验证记录、处于待复核状态："
                "报告不判定最高风险等级（no_verified_finding）；发现仅来自发现侧，"
                "其状态与等级需独立复核后才能作为漏洞结论。"
            )
        elif unverified_count:
            headline = (
                f"本次分析共 {total} 项发现；已验证部分最高风险等级为“{overall_level_cn}”（"
                + ("、".join(detail_parts) if detail_parts else "尚无确认结论")
                + f"）；另有 {unverified_count} 项未独立验证，未计入最高风险等级。"
            )
        else:
            headline = (
                f"本次分析共 {total} 项发现，最高风险等级为“{overall_level_cn}”；"
                + ("、".join(detail_parts) if detail_parts else "尚无确认结论")
                + "。"
            )

    return {
        "overall_level": overall_level,
        "overall_level_rank": overall_rank,
        "overall_level_cn": overall_level_cn,
        "headline": headline,
        # Machine-readable conclusion + the real execution state the headline was
        # derived from, so CLI/HTML/PDF projections share ONE wording instead of
        # re-deriving their own.
        "conclusion": conclusion,
        "termination_reason": term_reason,
        "termination_reasons": term_reasons,
        "execution_state": exec_state,
        "execution_reasons": exec_reasons,
        "counts": {
            "total": total,
            "confirmed": confirmed,
            "rejected": rejected,
            "pending": pending,
            "actionable": actionable,
            "unverified": unverified_count,
            "by_status": by_status,
        },
        "top_risks": top_risks,
        "termination_code": termination_code,
        "termination_detail": termination_detail,
    }


# ---------------------------------------------------------------------------
# AUD-06: model disclosure + credential redaction
# ---------------------------------------------------------------------------

#: Model-call evidence stages that describe an actual LLM invocation.
_MODEL_CALL_STAGES = frozenset({"model_call", "model_call_started"})

#: Settings attribute that holds the endpoint for a known provider.
_BASE_URL_SETTINGS = {
    "deepseek": "deepseek_base_url",
    "glm": "glm_base_url",
    "kimi": "kimi_base_url",
    "ollama": "ollama_base_url",
}

#: Fields projected from a model-call Evidence record written by the formal
#: producers (``llm.agent_observability`` / ``research.discovery``).  Values the
#: producer did not record stay ``None``; the report never reads them back from
#: a private log path outside the Evidence contract.
_MODEL_CALL_FIELDS = (
    "provider", "model", "call_mode", "max_output_tokens", "temperature",
    "reasoning_effort", "usage", "status", "purpose", "route_role", "run_id",
)

_MODEL_INFO_FIELDS = (
    "provider", "model", "base_url", "max_tokens", "reasoning_effort",
    "temperature", "call_mode", "run_id", "total_tokens",
)

# Credential-shaped strings (OpenAI-compatible ``sk-`` keys).  Replaced on every
# report surface so a key pasted into Task metadata can never leak.  The
# negative lookbehind keeps ordinary identifiers such as ``task-<uuid>`` intact.
_SECRET_PATTERN = re.compile(r"(?<![A-Za-z0-9_-])sk-[A-Za-z0-9_-]{8,}")
_REDACTED_SECRET = "sk-<redacted>"


def _redact_secrets(value: Any) -> Any:
    """Recursively replace credential-shaped strings in report content."""
    if isinstance(value, str):
        return _SECRET_PATTERN.sub(_REDACTED_SECRET, value)
    if isinstance(value, dict):
        return {
            _redact_secrets(key) if isinstance(key, str) else key: _redact_secrets(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_redact_secrets(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_redact_secrets(item) for item in value)
    return value


def _build_model_info(
    task: Any, evidence: list[Evidence],
) -> tuple[dict[str, Any], list[str]]:
    """Project provider/model/parameters/call-mode from durable facts.

    Sources, in order:
    1. ``model_call`` / ``model_call_started`` Evidence written by the formal
       producers (``llm.agent_observability`` for the async agent path,
       ``research.discovery`` for the sync discovery path); the per-call
       parameters/usage the producer recorded live there;
    2. Task metadata (``model_name`` / ``required_model_provider`` / ``run_id``);
    3. a read-only Settings projection for ``base_url`` only, and only when the
       run recorded exactly one provider.

    Anything unresolvable stays ``None`` and is returned as a missing-field name;
    this function never guesses a value.
    """
    records = _model_call_records(evidence)
    metadata = getattr(task, "metadata", {}) or {}

    providers = _distinct(record.get("provider") for record in records)
    models = _distinct(record.get("model") for record in records)

    provider = providers[0] if len(providers) == 1 else None
    if provider is None:
        recorded = metadata.get("required_model_provider")
        if isinstance(recorded, str) and recorded.strip() and not providers:
            provider = recorded.strip()
    model = models[0] if len(models) == 1 else None
    if model is None and not models:
        recorded = metadata.get("model_name")
        if isinstance(recorded, str) and recorded.strip():
            model = recorded.strip()

    base_url, base_url_source = (
        _base_url_for_provider(provider) if provider else (None, None)
    )

    call_modes = _distinct(_record_call_mode(record) for record in records)
    total_tokens, usage_available, usage_missing = _sum_usage(records)
    run_id = next(
        (record["run_id"] for record in records
         if isinstance(record.get("run_id"), str) and record["run_id"]),
        None,
    )
    if run_id is None:
        recorded = metadata.get("run_id")
        if isinstance(recorded, str) and recorded.strip():
            run_id = recorded.strip()

    model_info: dict[str, Any] = {
        "status": "recorded" if records else "no_model_calls",
        "provider": provider,
        "providers": providers,
        "model": model,
        "models": models,
        "base_url": base_url,
        "base_url_source": base_url_source,
        "max_tokens": _distribution(records, "max_output_tokens"),
        "reasoning_effort": _distribution(records, "reasoning_effort"),
        "temperature": _distribution(records, "temperature"),
        "call_mode": call_modes[0] if len(call_modes) == 1 else (
            "mixed" if call_modes else None
        ),
        "run_id": run_id,
        "sample_count": len(records),
        "usage_available_calls": usage_available,
        "usage_missing_calls": usage_missing,
        "total_tokens": total_tokens,
        "sources": [record["evidence_id"] for record in records][:64],
    }

    incomplete = [
        field for field in _MODEL_INFO_FIELDS
        if _missing_model_field(model_info, field)
    ]
    return model_info, incomplete


def _missing_model_field(model_info: dict[str, Any], field: str) -> bool:
    value = model_info.get(field)
    if field in {"max_tokens", "reasoning_effort", "temperature"}:
        # An empty distribution means "no call recorded this parameter".
        return not value
    return value is None


def _distinct(values: Any) -> list[str]:
    seen: list[str] = []
    for value in values:
        if isinstance(value, str) and value.strip() and value.strip() not in seen:
            seen.append(value.strip())
    return seen


def _record_call_mode(record: dict[str, Any]) -> str | None:
    explicit = record.get("call_mode")
    if isinstance(explicit, str) and explicit in {"async", "sync"}:
        return explicit
    # Producer mapping: the observability observer wraps ``generate_async``;
    # discovery calls the synchronous ``generate`` gateway.
    if record.get("producer") == "llm.agent_observability":
        return "async"
    if record.get("producer") == "research.discovery":
        return "sync"
    return None


def _distribution(records: list[dict[str, Any]], field: str) -> list[dict[str, Any]]:
    """Group one parameter by call site (``purpose``/``route_role``).

    Calls that never recorded the parameter are skipped: an absent value is
    reported through ``limitations`` rather than as a ``null`` distribution row.
    """
    grouped: dict[tuple[str, Any], int] = {}
    for record in records:
        value = record.get(field)
        if value is None:
            continue
        purpose = record.get("purpose") or record.get("route_role") or "unspecified"
        key = (str(purpose), value)
        grouped[key] = grouped.get(key, 0) + 1
    return [
        {"purpose": purpose, "value": value, "calls": calls}
        for (purpose, value), calls in sorted(
            grouped.items(), key=lambda item: (item[0][0], str(item[0][1])),
        )
    ]


def _sum_usage(
    records: list[dict[str, Any]],
) -> tuple[dict[str, int] | None, int, int]:
    """Sum token usage; ``None`` when no record carried a usage block."""
    prompt = completion = total = 0
    available = missing = 0
    for record in records:
        usage = record.get("usage")
        if not isinstance(usage, dict):
            missing += 1
            continue
        available += 1
        prompt += int(usage.get("prompt_tokens") or 0)
        completion += int(usage.get("completion_tokens") or 0)
        total += int(usage.get("total_tokens") or 0)
    if available == 0:
        return None, 0, missing
    return {
        "prompt_tokens": prompt,
        "completion_tokens": completion,
        "total_tokens": total,
    }, available, missing


def _model_call_records(evidence: list[Evidence]) -> list[dict[str, Any]]:
    """Merge started/completed model-call Evidence, preferring the completed one."""
    merged: dict[str, dict[str, Any]] = {}
    for item in evidence:
        data = item.data if isinstance(item.data, dict) else {}
        stage = data.get("stage")
        if stage not in _MODEL_CALL_STAGES:
            continue
        call_id = str(data.get("call_id") or item.evidence_id)
        record: dict[str, Any] = {
            "evidence_id": item.evidence_id,
            "producer": item.source,
            "stage": stage,
        }
        for field in _MODEL_CALL_FIELDS:
            if field in data:
                record[field] = data[field]
        existing = merged.get(call_id)
        if existing is not None and existing.get("stage") == "model_call":
            # A later "started" record must not downgrade the completed one.
            continue
        merged[call_id] = record
    return sorted(merged.values(), key=lambda item: item["evidence_id"])


def _base_url_for_provider(provider: str) -> tuple[str | None, str | None]:
    """Read-only Settings projection of the provider endpoint."""
    attribute = _BASE_URL_SETTINGS.get(provider.lower())
    if attribute is None:
        return None, None
    try:
        # Imported lazily: the report layer must not depend on settings at
        # import time, and an invalid/deployed environment must not break
        # report generation.
        from vulnagent.settings import Settings

        settings = Settings()
    except Exception:
        return None, "settings_unavailable"
    value = getattr(settings, attribute, None)
    if isinstance(value, str) and value.strip():
        return value.strip(), "settings_projection"
    return None, "settings_empty"

