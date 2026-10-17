"""Structured, evidence-first report generation."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from vulnagent.contracts import AnalysisContext, Evidence, EvidenceType, ReportRequest, ReportResult, VerificationResult, VulnerabilityCandidate, VulnerabilityStatus
from vulnagent.cases.case_pack import build_case_pack_from_context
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


def generate_report(context: AnalysisContext) -> dict[str, Any]:
    """Compatibility helper for callers that hold an ``AnalysisContext``."""
    return _build_content(ReportRequest(
        task=context.task,
        findings=context.findings,
        evidence=context.evidence,
        verifications=context.verifications,
    ))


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
    verifications_by_finding = {item.vulnerability_id: item for item in request.verifications}
    missing_evidence_ids: set[str] = set()
    findings: list[dict[str, Any]] = []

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
        rank = severity_rank(finding.severity)
        severity_by_finding[finding.vulnerability_id] = rank
        effective_status_by_finding[finding.vulnerability_id] = effective_status

        findings.append({
            "finding": finding.model_dump(mode="json"),
            "verification": verification.model_dump(mode="json") if verification else None,
            "evidence": [item.model_dump(mode="json") for item in related_evidence],
            "severity": _severity_block(finding.severity),
            # R7: project the evidence-based severity assessment sealed by the
            # verification boundary (never re-grade from title/CWE here).
            "severity_assessment": _severity_assessment_block(finding),
            # R7: per-finding case-pack integrity built from formal context.
            "case_pack": _case_pack_block(finding, verification, related_evidence, request.task),
            "reasoning": _reasoning_block(finding, verification, effective_status, evidence_by_id),
            "remediation": _remediation_block(finding, effective_status, rank),
        })

    statuses = {status.value: 0 for status in VulnerabilityStatus}

    for finding in request.findings:
        verification = verifications_by_finding.get(
            finding.vulnerability_id
        )
        effective_status = _effective_status(
            finding,
            verification
        )
        statuses[effective_status] += 1

    return {
        "compliance_notice": COMPLIANCE_NOTICE,
        "task": request.task.model_dump(mode="json"),
        "summary": {
            "finding_count": len(request.findings),
            "evidence_count": len(request.evidence),
            "verification_count": len(request.verifications),
            "findings_by_status": statuses,
            "findings_by_severity": _build_severity_distribution(request.findings),
            "severity_ordered_finding_ids": _build_severity_ordered_ids(request.findings),
            # R7: independent root causes (multi-dimensional dedup, not stack hash)
            # and how many per-finding case packs cleared the integrity gate.
            "independent_root_cause_count": _independent_root_cause_count(request.findings),
            "case_pack_complete_count": sum(
                1 for f in request.findings
                if (f.metadata.get("root_cause_identity")
                    and f.metadata.get("severity_assessment", {}).get("grade") not in (
                        None, "", "unknown"))
            ),
        },
        "findings": findings,
        "cwe_classification": _build_cwe_classification(request.findings),
        "evidence_timeline": _build_evidence_timeline(request.evidence, request.findings, request.verifications),
        "risk_summary": _build_risk_summary(request.findings, effective_status_by_finding, severity_by_finding, request.evidence, request.task),
        "binary_protection_analysis": _build_binary_protection_analysis(request.evidence),
        "software_code_security": _build_software_code_security(
            request.findings,
            request.evidence,
            verifications_by_finding,
        ),
        "evidence": [item.model_dump(mode="json") for item in request.evidence],
        "verifications": [item.model_dump(mode="json") for item in request.verifications],
        "evidence_graph": build_evidence_graph(request.findings, request.evidence, request.verifications),
        "mock": bool(request.findings) and all(
            item.metadata.get("mock") for item in request.findings
        ),
        "limitations": {
            "missing_evidence_ids": sorted(missing_evidence_ids),
            # Honesty gate: the projection may only claim the evidence chain is
            # complete when the referenced ids are ACTUALLY resolvable, not when
            # the list merely renders as empty.
            "evidence_complete": len(missing_evidence_ids) == 0,
            "unverified_finding_ids": sorted(
                finding.vulnerability_id
                for finding in request.findings
                if finding.vulnerability_id not in verifications_by_finding
            ),
        }
    }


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
        severity_counts[severity_label(finding.severity)] += 1
        classified_type = str(finding.metadata.get("risk_subtype") or finding.vulnerability_type)
        type_counts[classified_type] = type_counts.get(classified_type, 0) + 1
        verification = verifications.get(finding.vulnerability_id)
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
            severity_rank(finding.severity),
        )
        dossiers.append(
            {
                "dossier_id": f"dossier-{finding.vulnerability_id}",
                "finding_id": finding.vulnerability_id,
                "vulnerability_type": finding.vulnerability_type,
                "risk_subtype": finding.metadata.get("risk_subtype"),
                "cwe_id": normalize_cwe(finding.cwe_id),
                "title": finding.title,
                "risk_level": severity_label(finding.severity),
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
    if verification is not None:
        return verification.status.value
    return finding.status.value


def _severity_block(value: str | None) -> dict[str, Any]:
    return {
        "raw": value,
        "label": severity_label(value),
        "rank": severity_rank(value),
        "cn": severity_cn(value),
    }


def _severity_assessment_block(finding: VulnerabilityCandidate) -> dict[str, Any]:
    """Project the evidence-based severity assessment sealed upstream.

    The report never re-grades: it reads ``finding.metadata["severity_assessment"]``
    produced by the verification boundary.  When absent (e.g. a candidate that
    never reached the structured verifier), the grade is reported as
    ``unassessed`` rather than inferred from the title/CWE.
    """
    sa = finding.metadata.get("severity_assessment")
    if not isinstance(sa, dict):
        return {
            "grade": "unassessed",
            "evidence_based": False,
            "rationale": ["severity not evidence-assessed by the verification boundary"],
            "facts": {},
        }
    return {
        "grade": sa.get("grade", "unknown"),
        "evidence_based": bool(sa.get("evidence_based", False)),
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
    """
    pack = build_case_pack_from_context(
        finding, verification, evidence, task=task
    )
    integ = pack.integrity
    return {
        "case_id": pack.case_id,
        "complete": pack.complete,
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
    return [*SEVERITY_ORDER, "UNKNOWN"]


def _build_severity_distribution(findings: list[VulnerabilityCandidate]) -> dict[str, int]:
    counts = {label: 0 for label in _severity_labels()}
    for finding in findings:
        counts[severity_label(finding.severity)] += 1
    return counts


def _build_severity_ordered_ids(findings: list[VulnerabilityCandidate]) -> list[str]:
    ordered = sorted(
        findings,
        key=lambda f: (-severity_rank(f.severity), f.vulnerability_id),
    )
    return [finding.vulnerability_id for finding in ordered]


def _build_cwe_classification(findings: list[VulnerabilityCandidate]) -> dict[str, Any]:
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
        rank = severity_rank(finding.severity)
        bucket["count"] += 1
        bucket["max_severity_rank"] = max(bucket["max_severity_rank"], rank)
        bucket["severity_counts"][severity_label(finding.severity)] += 1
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


def _build_risk_summary(
    findings: list[VulnerabilityCandidate],
    effective_status_by_finding: dict[str, str],
    severity_by_finding: dict[str, int],
    evidence: list[Evidence] | None = None,
    task: Any = None,
) -> dict[str, Any]:
    by_status = {status.value: 0 for status in VulnerabilityStatus}
    for finding in findings:
        by_status[effective_status_by_finding[finding.vulnerability_id]] += 1

    total = len(findings)
    confirmed = by_status["confirmed"]
    rejected = by_status["rejected"]
    pending = by_status["candidate"] + by_status["verifying"] + by_status["uncertain"]
    actionable = total - rejected

    exec_state, exec_reasons = _derive_research_execution_state(evidence or [])

    # R7: terminal-state consistency.  A task that ended FAILED must report the
    # failure -- it must not be re-worded as "reporting" or as a completed
    # analysis.  The four branches (evidence missing / environment blocked /
    # no candidate in scope / explicitly rejected) are expressed below; here we
    # only add the explicit task-failure branch that overrides the "has findings"
    # wording.
    task_status = getattr(task, "status", None)
    task_status_v = getattr(task_status, "value", task_status)
    task_error = getattr(task, "error", None) or ""
    if task_status_v == "failed":
        err = task_error or "task ended in failed state"
        headline = (
            f"本次分析任务以失败终止（{err}）：已产生的 {total} 项候选仅为中间产物，"
            "不能据此判定目标安全或存在漏洞；需修复后重新分析。"
        )
        return {
            "overall_level": "NONE",
            "overall_level_rank": 0,
            "overall_level_cn": "无",
            "headline": headline,
            "conclusion": "task_failed",
            "execution_state": exec_state,
            "execution_reasons": [err, *exec_reasons],
            "counts": {
                "total": total,
                "confirmed": confirmed,
                "rejected": rejected,
                "pending": pending,
                "actionable": actionable,
                "by_status": by_status,
            },
            "top_risks": [],
        }

    actionable_findings = [
        finding
        for finding in findings
        if effective_status_by_finding[finding.vulnerability_id] != "rejected"
    ]
    overall_rank = max((severity_by_finding[finding.vulnerability_id] for finding in actionable_findings), default=0)
    if actionable_findings:
        overall_level = severity_label_from_rank(overall_rank)
        overall_level_cn = severity_cn(overall_level)
    else:
        overall_level = "NONE"
        overall_level_cn = "无"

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
        detail_parts = []
        if confirmed:
            detail_parts.append(f"已确认 {confirmed} 项")
        if rejected:
            detail_parts.append(f"已排除 {rejected} 项")
        if pending:
            detail_parts.append(f"另有 {pending} 项待复核")
        headline = (
            f"本次分析共 {total} 项发现，最高风险等级为“{overall_level_cn}”；"
            + ("、".join(detail_parts) if detail_parts else "尚无确认结论")
            + "。"
        )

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
            "severity": severity_label(finding.severity),
            "severity_rank": severity_by_finding[finding.vulnerability_id],
            "status": effective_status_by_finding[finding.vulnerability_id],
            "cwe_id": normalize_cwe(finding.cwe_id),
            "confidence": finding.confidence,
        }
        for finding in ordered[:TOP_RISKS_LIMIT]
    ]

    return {
        "overall_level": overall_level,
        "overall_level_rank": overall_rank,
        "overall_level_cn": overall_level_cn,
        "headline": headline,
        # Machine-readable conclusion + the real execution state the headline was
        # derived from, so CLI/HTML/PDF projections share ONE wording instead of
        # re-deriving their own.
        "conclusion": conclusion,
        "execution_state": exec_state,
        "execution_reasons": exec_reasons,
        "counts": {
            "total": total,
            "confirmed": confirmed,
            "rejected": rejected,
            "pending": pending,
            "actionable": actionable,
            "by_status": by_status,
        },
        "top_risks": top_risks,
    }
