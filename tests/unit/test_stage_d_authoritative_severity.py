"""Stage-D acceptance: the verification-bound severity assessment is the SINGLE
authority for report ordering, statistics and overview.

The discovery-side ``finding.severity`` is only a raw suggestion and must NOT
drive the summary distribution, the ordered list, the CWE bucket stats, or the
risk-summary top risks.  When the verification boundary never sealed a grade,
the finding lands in UNKNOWN even if the discovery side guessed HIGH.
"""
from __future__ import annotations

from vulnagent.contracts import (
    AnalysisContext,
    Task,
    Target,
    TargetType,
    VulnerabilityCandidate,
)
from vulnagent.report.generator import generate_report


def _task():
    return Task(task_id="t1", target=Target(
        target_id="libx", path="/x", target_type=TargetType.SOURCE, language="c"))


def _finding(vid, *, raw_severity, grade):
    metadata = {}
    if grade is not None:
        metadata["severity_assessment"] = {
            "grade": grade, "evidence_based": True,
            "rationale": ["evidence-based"], "facts": {},
        }
    return VulnerabilityCandidate(
        vulnerability_id=vid, task_id="t1", title=f"finding {vid}",
        vulnerability_type="CWE-787", cwe_id="CWE-787",
        description="h", target_id="libx", source_agent="audit",
        confidence=0.5, severity=raw_severity, metadata=metadata,
    )


def test_stats_follow_assessment_not_discovery_severity() -> None:
    # f1: discovery said LOW, but the evidence-based assessment says CRITICAL.
    # f2: discovery said CRITICAL, but never reached the structured verifier
    #     (unassessed) -> must fall into UNKNOWN, NOT CRITICAL.
    f1 = _finding("f1", raw_severity="LOW", grade="critical")
    f2 = _finding("f2", raw_severity="CRITICAL", grade=None)
    ctx = AnalysisContext(task=_task(), findings=[f1, f2])
    content = generate_report(ctx)

    dist = content["summary"]["findings_by_severity"]
    assert dist["CRITICAL"] == 1   # f1 (assessment), NOT f2 (raw CRITICAL)
    assert dist["UNKNOWN"] == 1    # f2 unassessed, despite raw CRITICAL
    assert dist["LOW"] == 0        # f1's raw LOW must not leak into stats

    ordered = content["summary"]["severity_ordered_finding_ids"]
    assert ordered == ["f1", "f2"]

    risk = content["risk_summary"]
    assert risk["overall_level"] == "CRITICAL"
    assert risk["top_risks"][0]["vulnerability_id"] == "f1"
    assert risk["top_risks"][0]["severity"] == "CRITICAL"


def test_raw_discovery_severity_is_projected_as_suggestion() -> None:
    f1 = _finding("f1", raw_severity="LOW", grade="critical")
    ctx = AnalysisContext(task=_task(), findings=[f1])
    row = generate_report(ctx)["findings"][0]
    # Raw discovery suggestion, explicitly labelled -- not the authority.
    assert row["severity"]["raw"] == "LOW"
    assert row["severity"]["authority"] == "discovery_suggestion"
    # The authoritative block carries the verification grade.
    assert row["severity_assessment"]["grade"] == "critical"


def test_unassessed_finding_is_unknown_bucket() -> None:
    f = _finding("f", raw_severity="HIGH", grade=None)
    ctx = AnalysisContext(task=_task(), findings=[f])
    row = generate_report(ctx)["findings"][0]
    assert row["severity_assessment"]["grade"] == "unassessed"
    # Even though raw severity is HIGH, the statistic bucket is UNKNOWN.
    assert generate_report(ctx)["summary"]["findings_by_severity"]["HIGH"] == 0
