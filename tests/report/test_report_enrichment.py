"""Tests for the enriched structured report sections.

Covers CWE classification, severity distribution/ordering, the evidence
timeline, per-finding verification reasoning, the risk summary (including
rejected-finding handling) and remediation guidance, plus JSON serialisability.
The existing ``test_structured_report.py`` stays untouched as regression.
"""

import json
from datetime import date, datetime, timezone
from enum import Enum

import pytest

from vulnagent.contracts import (
    Evidence,
    EvidenceType,
    ReportRequest,
    Target,
    TargetType,
    Task,
    TaskStatus,
    VerificationResult,
    VulnerabilityCandidate,
    VulnerabilityStatus,
)
from vulnagent.report.generator import MockReportGenerator
from vulnagent.report.remediation import DISCLAIMER, REJECTED_GUIDANCE

_UTC = timezone.utc


def _task(task_id: str = "task-1", metadata: dict | None = None) -> Task:
    return Task(
        task_id=task_id,
        target=Target(target_id="target-1", path="fixture.py", target_type=TargetType.SOURCE),
        metadata=dict(metadata or {}),
    )


def _finding(
    vid: str,
    *,
    severity: str | None = None,
    cwe_id: str | None = None,
    status: VulnerabilityStatus = VulnerabilityStatus.CANDIDATE,
    vulnerability_type: str = "injection",
    confidence: float = 0.7,
    evidence_ids: list[str] | None = None,
    title: str | None = None,
) -> VulnerabilityCandidate:
    # Stage-D: the report's ordering/stats/overview read the authoritative
    # verification-bound ``severity_assessment`` grade, NOT the discovery-side
    # ``severity``.  These fixtures seal an assessment matching the intended
    # grade so the statistics exercise the new authority field.
    metadata: dict = {}
    if severity is not None:
        metadata["severity_assessment"] = {
            "grade": severity.lower(),
            "evidence_based": True,
            "rationale": ["fixture evidence-based assessment"],
            "facts": {},
        }
    return VulnerabilityCandidate(
        vulnerability_id=vid,
        task_id="task-1",
        title=title or f"finding {vid}",
        vulnerability_type=vulnerability_type,
        description="fixture finding",
        target_id="target-1",
        source_agent="audit",
        confidence=confidence,
        severity=severity,
        cwe_id=cwe_id,
        status=status,
        evidence_ids=evidence_ids or [],
        metadata=metadata,
    )


def _evidence(eid: str, *, created_at: datetime | None = None) -> Evidence:
    return Evidence(
        evidence_id=eid,
        task_id="task-1",
        evidence_type=EvidenceType.SOURCE_LOCATION,
        source="audit",
        description=f"evidence {eid}",
        reliability=0.8,
        created_by="audit",
        created_at=created_at or datetime(2026, 9, 10, tzinfo=_UTC),
    )


def _verification(
    vid: str,
    *,
    status: VulnerabilityStatus = VulnerabilityStatus.CONFIRMED,
    confidence: float = 0.9,
    rationale: str = "reproduced in a controlled run",
    evidence_ids: list[str] | None = None,
    grade: str | None = None,
) -> VerificationResult:
    metadata = {}
    if grade is not None:
        metadata["severity_assessment"] = {
            "grade": grade.lower(),
            "evidence_based": True,
            "rationale": ["fixture verification-sealed assessment"],
            "facts": {},
        }
    return VerificationResult(
        vulnerability_id=vid,
        task_id="task-1",
        status=status,
        confidence=confidence,
        rationale=rationale,
        evidence_ids=evidence_ids or [],
        metadata=metadata,
    )


def _verifications_for(
    findings: list[VulnerabilityCandidate],
    *,
    statuses: dict[str, VulnerabilityStatus] | None = None,
) -> list[VerificationResult]:
    """AUD-06: a report statistic only trusts a ``VerificationResult``.

    The fixture findings seal their grade in metadata; this helper mirrors it
    into a verification object so the statistics exercise the real authority
    path instead of the (no longer accepted) discovery-metadata fallback.
    """
    statuses = statuses or {}
    return [
        _verification(
            finding.vulnerability_id,
            status=statuses.get(
                finding.vulnerability_id, VulnerabilityStatus.CONFIRMED,
            ),
            grade=finding.metadata.get("severity_assessment", {}).get("grade"),
        )
        for finding in findings
    ]


async def test_cwe_classification_groups_and_unclassified_bucket_last() -> None:
    findings = [
        _finding("f1", severity="HIGH", cwe_id="cwe-120"),
        _finding("f2", severity="CRITICAL", cwe_id="CWE-89"),
        _finding("f3", severity="LOW", cwe_id=None, status=VulnerabilityStatus.REJECTED),
    ]
    report = await MockReportGenerator().generate(ReportRequest(
        task=_task(), findings=findings,
        verifications=_verifications_for(
            findings, statuses={"f3": VulnerabilityStatus.REJECTED},
        ),
    ))

    groups = report.content["cwe_classification"]["groups"]
    assert len(groups) == 3
    # The unclassified bucket always comes last.
    assert groups[-1]["cwe_id"] is None
    assert groups[-1]["cwe_label"] == "未关联CWE"
    assert groups[-1]["finding_ids"] == ["f3"]

    by_cwe = {group["cwe_id"]: group for group in groups}
    group_120 = by_cwe["CWE-120"]  # normalized from "cwe-120"
    assert group_120["count"] == 1
    assert group_120["max_severity"] == "HIGH"
    assert group_120["max_severity_rank"] == 4
    assert group_120["finding_ids"] == ["f1"]
    assert group_120["severity_counts"]["HIGH"] == 1
    assert by_cwe["CWE-89"]["max_severity"] == "CRITICAL"


async def test_severity_distribution_ordering_and_input_order_preserved() -> None:
    findings = [
        _finding("fA", severity="CRITICAL"),
        _finding("fB", severity="MEDIUM"),
        _finding("fC", severity=None),
        _finding("fD", severity="INFO"),
        _finding("fE", severity="HIGH"),
    ]
    report = await MockReportGenerator().generate(ReportRequest(
        task=_task(), findings=findings,
        verifications=_verifications_for(findings),
    ))

    summary = report.content["summary"]
    assert summary["findings_by_severity"] == {
        "CRITICAL": 1,
        "HIGH": 1,
        "MEDIUM": 1,
        "LOW": 0,
        "INFO": 1,
        # fC was verified but never evidence-assessed -> UNKNOWN, distinct from
        # the AUD-06 UNVERIFIED bucket used when no verification exists at all.
        "UNKNOWN": 1,
        "UNVERIFIED": 0,
    }
    assert summary["severity_ordered_finding_ids"] == ["fA", "fE", "fB", "fD", "fC"]

    # The findings[] array keeps the input order; ordering is exposed separately.
    assert [row["finding"]["vulnerability_id"] for row in report.content["findings"]] == ["fA", "fB", "fC", "fD", "fE"]

    rows = {row["finding"]["vulnerability_id"]: row["severity"] for row in report.content["findings"]}
    # Stage-D: the raw discovery-side severity is projected as a suggestion,
    # explicitly labelled so it is never mistaken for the authoritative grade.
    # G4: also marked "verified=False" and "label_unverified=未核定".
    assert rows["fA"] == {"raw": "CRITICAL", "label": "CRITICAL", "rank": 5, "cn": "严重",
                           "authority": "discovery_suggestion", "verified": False,
                           "label_unverified": "未核定"}
    assert rows["fC"] == {"raw": None, "label": "UNKNOWN", "rank": 0, "cn": "未知",
                          "authority": "discovery_suggestion", "verified": False,
                          "label_unverified": "未核定"}


async def test_evidence_timeline_is_chronological_with_deterministic_tie_break() -> None:
    early = _evidence("e-early", created_at=datetime(2026, 9, 10, 0, tzinfo=_UTC))
    same_time = datetime(2026, 9, 10, 10, tzinfo=_UTC)
    zeta = _evidence("e-zeta", created_at=same_time)
    alpha = _evidence("e-alpha", created_at=same_time)

    finding = _finding("f1", severity="HIGH", evidence_ids=["e-early", "e-zeta"])
    verification = _verification("f1", evidence_ids=["e-zeta"])

    # Feed a deliberately scrambled order; output must be canonical.
    report = await MockReportGenerator().generate(ReportRequest(
        task=_task(),
        findings=[finding],
        evidence=[zeta, early, alpha],
        verifications=[verification],
    ))

    timeline = report.content["evidence_timeline"]
    assert [entry["evidence_id"] for entry in timeline] == ["e-early", "e-alpha", "e-zeta"]
    assert all(isinstance(entry["timestamp"], str) for entry in timeline)

    by_id = {entry["evidence_id"]: entry for entry in timeline}
    assert by_id["e-early"]["linked_finding_ids"] == ["f1"]
    assert by_id["e-early"]["linked_verification_ids"] == []
    assert by_id["e-zeta"]["linked_finding_ids"] == ["f1"]
    assert by_id["e-zeta"]["linked_verification_ids"] == ["f1"]
    assert by_id["e-alpha"]["linked_finding_ids"] == []
    assert by_id["e-early"]["evidence_type"] == "source_location"
    assert by_id["e-early"]["created_by"] == "audit"


async def test_evidence_timeline_accepts_naive_timestamps() -> None:
    evidence = _evidence("e-naive", created_at=datetime(2026, 9, 10, 3, 0))
    report = await MockReportGenerator().generate(ReportRequest(task=_task(), evidence=[evidence]))

    timeline = report.content["evidence_timeline"]
    assert len(timeline) == 1
    assert timeline[0]["evidence_id"] == "e-naive"
    assert isinstance(timeline[0]["timestamp"], str)


async def test_per_finding_verification_reasoning_verified_and_unverified() -> None:
    store = [_evidence("evidence-1")]
    verified = _finding("f1", severity="HIGH", evidence_ids=["evidence-1"])
    unverified = _finding("f2", severity="MEDIUM")
    verification = _verification("f1", rationale="reproduced safely", evidence_ids=["evidence-1"])

    report = await MockReportGenerator().generate(ReportRequest(
        task=_task(),
        findings=[verified, unverified],
        evidence=store,
        verifications=[verification],
    ))

    reasoning = {row["finding"]["vulnerability_id"]: row["reasoning"] for row in report.content["findings"]}
    assert reasoning["f1"]["verification_present"] is True
    assert reasoning["f1"]["verified"] is True
    assert reasoning["f1"]["status"] == "confirmed"
    assert reasoning["f1"]["confidence"] == 0.9
    assert reasoning["f1"]["rationale"] == "reproduced safely"
    assert reasoning["f1"]["based_on_evidence_ids"] == ["evidence-1"]
    assert "确认" in reasoning["f1"]["note"]

    assert reasoning["f2"]["verification_present"] is False
    assert reasoning["f2"]["verified"] is False
    # AUD-06: without a VerificationResult the status is ``unverified`` -- the
    # discovery-side ``candidate`` is never presented as a conclusion.
    assert reasoning["f2"]["status"] == "unverified"
    assert reasoning["f2"]["confidence"] is None
    assert reasoning["f2"]["rationale"] is None
    assert reasoning["f2"]["based_on_evidence_ids"] == []
    assert "尚未经过独立验证" in reasoning["f2"]["note"]


async def test_verification_assessment_separates_unavailable_replay_from_no_reproduction() -> None:
    unavailable = _finding("f-unavailable", status=VulnerabilityStatus.UNCERTAIN)
    reproduced_unfixed = _finding("f-unfixed", status=VulnerabilityStatus.UNCERTAIN)
    normal_poc_without_regression = _finding(
        "f-normal-poc", status=VulnerabilityStatus.UNCERTAIN,
    )
    reproduced_unfixed.metadata["novelty_status"] = "novelty_unverified"
    verifications = [
        VerificationResult(
            vulnerability_id="f-unavailable",
            task_id="task-1",
            status=VulnerabilityStatus.UNCERTAIN,
            confidence=0.0,
            rationale="identity mismatch prevented independent replay",
            metadata={
                "failure_classification": "input_identity_mismatch",
                # Historical records may carry the old conflated label. The
                # report must trust the tuple and correct the projection.
                "verification_record": {
                    "fault_reproduced": None,
                    "root_cause_supported": None,
                    "fix_validated": None,
                    "course_judge_status": "not_judged",
                    "verdict_label": "not_reproduced",
                },
            },
        ),
        VerificationResult(
            vulnerability_id="f-unfixed",
            task_id="task-1",
            status=VulnerabilityStatus.UNCERTAIN,
            confidence=0.5,
            rationale="fault and root cause independently reproduced; no fixed build supplied",
            metadata={
                "verification_record": {
                    "fault_reproduced": True,
                    "root_cause_supported": True,
                    "fix_validated": None,
                    "course_judge_status": "not_judged",
                    "verdict_label": "fault_reproduced_fix_unvalidated",
                },
            },
        ),
        VerificationResult(
            vulnerability_id="f-normal-poc",
            task_id="task-1",
            status=VulnerabilityStatus.UNCERTAIN,
            confidence=0.5,
            rationale=(
                "Independent replay reproduced the fault and corroborated the "
                "root cause, but the fix was NOT validated (missing fixed_sources / "
                "fixed build failed / fixed still crashes / abnormal exit)."
            ),
            metadata={
                # Re-project a persisted legacy record with the known stale
                # generic wrapper label; the four-tuple is authoritative.
                "failure_classification": "harness_env_fault",
                "replay_metadata": {
                    "independent_replay": True,
                    "replay": {
                        "fault_reproduced": True,
                        "root_cause_supported": True,
                        "fixed_compared": True,
                        "fixed_terminal_state": "normal_exit",
                        "fix_validated": None,
                    },
                },
                "verification_record": {
                    "fault_reproduced": True,
                    "root_cause_supported": True,
                    "fix_validated": None,
                    "course_judge_status": "not_judged",
                    "verdict_label": "fault_reproduced_fix_unvalidated",
                },
            },
        ),
    ]
    report = await MockReportGenerator().generate(ReportRequest(
        task=_task(),
        findings=[unavailable, reproduced_unfixed, normal_poc_without_regression],
        verifications=verifications,
    ))

    assessments = {
        row["finding"]["vulnerability_id"]: row["verification_assessment"]
        for row in report.content["findings"]
    }
    assert assessments["f-unavailable"]["fault_reproduced"] is None
    assert assessments["f-unavailable"]["verdict_label"] == "verification_unavailable"
    assert "故障复现：未知" in assessments["f-unavailable"]["summary"]
    assert "input_identity_mismatch" in assessments["f-unavailable"]["summary"]

    assert assessments["f-unfixed"]["fault_reproduced"] is True
    assert assessments["f-unfixed"]["root_cause_supported"] is True
    assert assessments["f-unfixed"]["fix_validated"] is None
    assert assessments["f-unfixed"]["novelty_status"] == "novelty_unverified"
    assert "故障已复现，修复尚未验证" in assessments["f-unfixed"]["summary"]
    assert "新颖性：待外部核查" in assessments["f-unfixed"]["summary"]

    normal_poc = assessments["f-normal-poc"]
    assert normal_poc["fix_validated"] is None
    assert normal_poc["failure_classification"] == "fix_validation_inconclusive"
    assert (
        "修复验证：同一故障输入下修复版正常退出；合法功能回归未验证"
        in normal_poc["summary"]
    )
    assert "修复版对同一故障输入正常退出" in normal_poc["display_rationale"]
    assert "fixed build failed" not in normal_poc["display_rationale"]
    assert (
        "fixed build failed" in report.content["findings"][2]["verification"]["rationale"]
    )


@pytest.mark.asyncio
async def test_verification_assessment_does_not_infer_unknown_root_cause_from_fixed_build() -> None:
    finding = _finding("f-root-unknown", status=VulnerabilityStatus.UNCERTAIN)
    verification = VerificationResult(
        vulnerability_id="f-root-unknown",
        task_id="task-1",
        status=VulnerabilityStatus.UNCERTAIN,
        confidence=0.5,
        rationale="fault and fixed build observations exist, but root cause is not bound",
        metadata={
            "verification_record": {
                "fault_reproduced": True,
                "root_cause_supported": None,
                "fix_validated": True,
                "course_judge_status": "not_judged",
                "verdict_label": "reproduced_and_fixed",
            },
        },
    )
    report = await MockReportGenerator().generate(ReportRequest(
        task=_task(), findings=[finding], verifications=[verification],
    ))

    assessment = report.content["findings"][0]["verification_assessment"]
    assert assessment["fault_reproduced"] is True
    assert assessment["root_cause_supported"] is None
    assert assessment["fix_validated"] is True
    assert assessment["verdict_label"] == "root_cause_unavailable"
    assert "根因支持：未知" in assessment["summary"]
    assert "候选根因尚无法判定" in assessment["summary"]


async def test_risk_summary_excludes_rejected_findings() -> None:
    findings = [
        _finding("r1", severity="CRITICAL", status=VulnerabilityStatus.REJECTED),
        _finding("r2", severity="HIGH"),
        _finding("r3", severity="MEDIUM"),
    ]
    verification = _verification("r2", grade="high")

    report = await MockReportGenerator().generate(ReportRequest(
        task=_task(),
        findings=findings,
        verifications=[
            verification,
            _verification("r1", status=VulnerabilityStatus.REJECTED, grade="critical"),
        ],
    ))

    risk = report.content["risk_summary"]
    assert risk["overall_level"] == "HIGH"  # the rejected CRITICAL finding does not drive the level
    assert risk["overall_level_rank"] == 4
    assert risk["overall_level_cn"] == "高"
    assert "最高风险等级为“高”" in risk["headline"]
    assert "已确认 1 项" in risk["headline"]
    assert "已排除 1 项" in risk["headline"]

    assert risk["counts"]["total"] == 3
    assert risk["counts"]["confirmed"] == 1
    assert risk["counts"]["rejected"] == 1
    assert risk["counts"]["pending"] == 1
    assert risk["counts"]["actionable"] == 2

    top_risk_ids = [entry["vulnerability_id"] for entry in risk["top_risks"]]
    assert top_risk_ids == ["r2", "r3"]
    assert risk["top_risks"][0]["status"] == "confirmed"


async def test_risk_summary_is_none_when_all_findings_rejected() -> None:
    findings = [
        _finding("r1", severity="CRITICAL", status=VulnerabilityStatus.REJECTED),
        _finding("r2", severity="HIGH", status=VulnerabilityStatus.REJECTED),
    ]
    report = await MockReportGenerator().generate(ReportRequest(
        task=_task(), findings=findings,
        verifications=_verifications_for(
            findings, statuses={
                "r1": VulnerabilityStatus.REJECTED,
                "r2": VulnerabilityStatus.REJECTED,
            },
        ),
    ))

    risk = report.content["risk_summary"]
    assert risk["overall_level"] == "NONE"
    assert risk["overall_level_rank"] == 0
    assert risk["overall_level_cn"] == "无"
    assert risk["counts"]["rejected"] == 2
    assert risk["counts"]["actionable"] == 0
    assert risk["top_risks"] == []
    # W7 P0-5: when candidates exist but are ALL rejected, the wording must say
    # "independently re-reviewed / excluded", and the machine-readable
    # conclusion must distinguish this from a zero-candidate / blocked run.
    assert "均经独立复核排除（rejected）" in risk["headline"]
    assert risk["conclusion"] == "all_rejected"


async def test_failed_task_preserves_confirmed_risk_projection() -> None:
    task = _task().model_copy(update={
        "status": TaskStatus.FAILED,
        "error": "post-verification report export failed",
    })
    report = await MockReportGenerator().generate(ReportRequest(
        task=task,
        findings=[_finding(
            "confirmed-high", severity="HIGH",
            status=VulnerabilityStatus.CONFIRMED,
        )],
        verifications=[_verification(
            "confirmed-high", status=VulnerabilityStatus.CONFIRMED, grade="high",
        )],
    ))

    risk = report.content["risk_summary"]
    assert risk["conclusion"] == "task_failed"
    assert risk["overall_level"] == "HIGH"
    assert risk["counts"]["confirmed"] == 1
    assert risk["top_risks"][0]["vulnerability_id"] == "confirmed-high"
    assert risk["top_risks"][0]["status"] == "confirmed"
    assert "失败状态终止" in risk["headline"]
    assert "已确认 1 项" in risk["headline"]
    assert "不能据此判定目标安全" in risk["headline"]


async def test_execution_limit_evidence_controls_budget_termination_projection() -> None:
    limit = Evidence(
        evidence_id="ev-run-execution_limit",
        task_id="task-1",
        evidence_type=EvidenceType.TOOL_RESULT,
        source="research.discovery",
        description="Dynamic execution stopped at the shared Task budget.",
        data={
            "status": "deferred_by_budget",
            "verdict": "budget_exhausted",
            "reason": "remaining budget reserved for evidence readback",
        },
        reliability=1.0,
        created_by="research.discovery",
    )
    report = await MockReportGenerator().generate(ReportRequest(
        task=_task(), evidence=[limit],
    ))

    risk = report.content["risk_summary"]
    assert risk["termination_reason"] == "deferred_by_budget"
    assert "remaining budget reserved" in risk["termination_reasons"][0]
    assert "预算耗尽" in risk["headline"]


async def test_task_budget_exhaustion_before_fuzz_is_not_reported_as_generic_failure() -> None:
    task = Task(
        task_id="budget-expired-task",
        target=Target(
            target_id="target-1", path="fixture.py", target_type=TargetType.SOURCE,
        ),
        status=TaskStatus.FAILED,
        error="Task ended after budget exhaustion",
        metadata={
            "termination": {
                "termination_code": "budget_exhausted",
                "termination_detail": "task_budget_exhausted_before_fuzz",
            },
        },
    )
    report = await MockReportGenerator().generate(ReportRequest(task=task))

    risk = report.content["risk_summary"]
    assert risk["termination_reason"] == "deferred_by_budget"
    assert risk["termination_reasons"] == ["task_budget_exhausted_before_fuzz"]
    assert "预算耗尽" in risk["headline"]


@pytest.mark.parametrize(
    "termination_code", ["chunk_plan_exhausted", "wall_cap_truncated"],
)
async def test_longhaul_stop_codes_are_not_reported_as_completed(
    termination_code: str,
) -> None:
    task = Task(
        task_id=f"longhaul-{termination_code}-task",
        target=Target(
            target_id="target-1", path="fixture.py", target_type=TargetType.SOURCE,
        ),
        status=TaskStatus.COMPLETED,
        metadata={
            "termination": {"termination_code": termination_code},
        },
    )
    report = await MockReportGenerator().generate(ReportRequest(task=task))

    risk = report.content["risk_summary"]
    assert risk["termination_reason"] == termination_code
    assert risk["termination_reason"] != "completed"
    if termination_code == "wall_cap_truncated":
        assert "截断" in risk["headline"]
    if termination_code == "chunk_plan_exhausted":
        assert "计划" in risk["headline"]
        assert "不是安全性证明" in risk["headline"]


async def test_verification_budget_deferral_is_visible_on_a_completed_task() -> None:
    evidence = Evidence(
        evidence_id="verification-budget-evidence",
        task_id="task-1",
        evidence_type=EvidenceType.VERIFICATION_RESULT,
        source="verification",
        description="Independent verification was deferred.",
        data={
            "verification_deferred": True,
            "verification_deferred_reason": "task_budget_exhausted",
        },
        reliability=0.5,
        created_by="verification",
    )
    task = _task()
    task.status = TaskStatus.COMPLETED

    report = await MockReportGenerator().generate(ReportRequest(
        task=task, evidence=[evidence],
    ))

    risk = report.content["risk_summary"]
    assert risk["termination_reason"] == "deferred_by_budget"
    assert risk["termination_reasons"] == ["task_budget_exhausted"]
    assert "预算耗尽" in risk["headline"]


async def test_remediation_priority_sources_and_disclaimer() -> None:
    findings = [
        _finding("a", severity="CRITICAL", cwe_id="cwe-120"),                       # CWE-120, confirmed
        _finding("b", severity="HIGH", cwe_id=None, vulnerability_type="command_injection"),  # type fallback, candidate
        _finding("c", severity="MEDIUM", cwe_id=None, vulnerability_type="exotic_future"),     # generic, confirmed
        _finding("d", severity="CRITICAL", cwe_id="CWE-120", status=VulnerabilityStatus.REJECTED),
    ]
    verifications = [
        _verification("a"), _verification("c"),
        _verification("d", status=VulnerabilityStatus.REJECTED),
    ]

    report = await MockReportGenerator().generate(ReportRequest(
        task=_task(),
        findings=findings,
        verifications=verifications,
    ))

    remediation = {row["finding"]["vulnerability_id"]: row["remediation"] for row in report.content["findings"]}

    assert remediation["a"]["knowledge_source"] == "CWE-120"
    assert remediation["a"]["priority"] == 0
    assert remediation["a"]["priority_label"] == "P0·紧急"
    assert remediation["a"]["guidance"]

    assert remediation["b"]["knowledge_source"] == "type:command_injection"
    # AUD-06: no VerificationResult -> status ``unverified``, so the
    # verification-bound severity rank is 0 and the priority drops to P4
    # instead of inheriting the raw discovery-side HIGH.
    assert remediation["b"]["priority_label"] == "P4·信息"

    assert remediation["c"]["knowledge_source"] == "generic"
    assert remediation["c"]["priority_label"] == "P2·中"

    assert remediation["d"]["knowledge_source"] == "rejected"
    assert remediation["d"]["priority"] == 5
    assert remediation["d"]["priority_label"] == "无需处理"
    assert remediation["d"]["guidance"] == REJECTED_GUIDANCE

    for block in remediation.values():
        assert block["disclaimer"] == DISCLAIMER
        assert block["disclaimer"]


async def test_content_is_json_serialisable_and_backward_compatible() -> None:
    finding = _finding("f1", severity="HIGH", cwe_id="CWE-120", evidence_ids=["evidence-1", "missing"])
    evidence = _evidence("evidence-1", created_at=datetime(2026, 9, 10, tzinfo=_UTC))
    verification = _verification("f1", evidence_ids=["evidence-1"])

    report = await MockReportGenerator().generate(ReportRequest(
        task=_task(),
        findings=[finding],
        evidence=[evidence],
        verifications=[verification],
    ))

    # Old paths still present.
    assert report.content["summary"]["finding_count"] == 1
    assert report.content["findings"][0]["verification"]["status"] == "confirmed"
    assert report.content["limitations"]["missing_evidence_ids"] == ["missing"]
    # AUD-07: the evidence chain is NOT complete when referenced ids are missing,
    # even though the list renders; unknown profile stays "" (no mock claim).
    assert report.content["limitations"]["evidence_complete"] is False
    assert report.content["limitations"]["execution_profile"] == ""
    assert report.content["mock"] is False
    assert report.content["evidence_graph"]["edges"]
    for key in ("task", "findings", "evidence", "verifications", "evidence_graph", "limitations", "mock", "cwe_classification", "evidence_timeline", "risk_summary"):
        assert key in report.content
    for key in ("finding", "verification", "evidence", "severity", "reasoning", "remediation"):
        assert key in report.content["findings"][0]

    dumped = json.dumps(report.content, ensure_ascii=False, allow_nan=False)
    assert dumped

    def _walk(value) -> None:
        if isinstance(value, dict):
            for child in value.values():
                _walk(child)
        elif isinstance(value, list):
            for child in value:
                _walk(child)
        else:
            assert not isinstance(value, (datetime, date, Enum, set)), type(value)

    _walk(report.content)


async def test_mock_projection_reads_source_run_profile_not_findings() -> None:
    """AUD-10: mock 判定只看案例来源运行 profile，空 findings 也能判定。"""
    mock_report = await MockReportGenerator().generate(ReportRequest(
        task=_task(metadata={"execution_profile": "mock"}),
        findings=[],
        evidence=[],
        verifications=[],
    ))
    assert mock_report.content["mock"] is True
    assert mock_report.content["limitations"]["execution_profile"] == "mock"

    real_report = await MockReportGenerator().generate(ReportRequest(
        task=_task(metadata={"execution_profile": "v03-source"}),
        findings=[],
        evidence=[],
        verifications=[],
    ))
    assert real_report.content["mock"] is False
    assert real_report.content["limitations"]["execution_profile"] == "v03-source"
