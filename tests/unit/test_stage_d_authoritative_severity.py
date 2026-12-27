"""Stage-D acceptance: the verification-bound severity assessment is the SINGLE
authority for report ordering, statistics and overview.

The discovery-side ``finding.severity`` is only a raw suggestion and must NOT
drive the summary distribution, the ordered list, the CWE bucket stats, or the
risk-summary top risks.

AUD-06 tightened this further: the authoritative grade must come from the
``VerificationResult`` (its sealed ``severity_assessment``), and a finding with
no independent verification lands in the ``UNVERIFIED`` bucket instead of
UNKNOWN -- it is not "severity unknown", it is "never verified".
"""
from __future__ import annotations

from vulnagent.contracts import (
    AnalysisContext,
    Task,
    Target,
    TargetType,
    VerificationResult,
    VulnerabilityCandidate,
    VulnerabilityStatus,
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


def _verification(vid, *, grade, status=VulnerabilityStatus.UNCERTAIN):
    metadata = {}
    if grade is not None:
        metadata["severity_assessment"] = {
            "grade": grade, "evidence_based": True,
            "rationale": ["sealed by the verification boundary"], "facts": {},
        }
    return VerificationResult(
        vulnerability_id=vid, task_id="t1", status=status, confidence=0.8,
        rationale="independent replay", evidence_ids=[], metadata=metadata,
    )


def test_stats_use_verification_assessment_grade() -> None:
    # f1: discovery said LOW, the verification-sealed assessment says CRITICAL.
    # f2: discovery said CRITICAL but never reached the verifier -> UNVERIFIED
    #     (not CRITICAL, and no longer UNKNOWN).
    f1 = _finding("f1", raw_severity="LOW", grade=None)
    f2 = _finding("f2", raw_severity="CRITICAL", grade=None)
    verifications = [_verification("f1", grade="critical")]
    ctx = AnalysisContext(
        task=_task(), findings=[f1, f2], verifications=verifications,
    )
    content = generate_report(ctx)

    dist = content["summary"]["findings_by_severity"]
    assert dist["CRITICAL"] == 1   # f1 (verification assessment), NOT f2
    assert dist["UNVERIFIED"] == 1  # f2 has no VerificationResult
    assert dist["UNKNOWN"] == 0
    assert dist["LOW"] == 0        # f1's raw LOW must not leak into stats

    ordered = content["summary"]["severity_ordered_finding_ids"]
    assert ordered == ["f1", "f2"]

    risk = content["risk_summary"]
    assert risk["overall_level"] == "CRITICAL"
    assert risk["top_risks"][0]["vulnerability_id"] == "f1"
    assert risk["top_risks"][0]["severity"] == "CRITICAL"


def test_verification_grade_wins_over_finding_metadata_copy() -> None:
    """The verification object is the authority, not the copied metadata."""
    finding = _finding("f1", raw_severity="LOW", grade="high")
    verification = _verification("f1", grade="critical")
    ctx = AnalysisContext(
        task=_task(), findings=[finding], verifications=[verification],
    )
    content = generate_report(ctx)

    assert content["findings"][0]["severity_assessment"]["authority"] == "verification"
    assert content["findings"][0]["severity_assessment"]["grade"] == "critical"
    assert content["summary"]["findings_by_severity"]["CRITICAL"] == 1
    assert content["summary"]["findings_by_severity"]["HIGH"] == 0


def test_raw_discovery_severity_is_projected_as_suggestion() -> None:
    f1 = _finding("f1", raw_severity="LOW", grade="critical")
    ctx = AnalysisContext(task=_task(), findings=[f1])
    row = generate_report(ctx)["findings"][0]
    # Raw discovery suggestion, explicitly labelled -- not the authority.
    assert row["severity"]["raw"] == "LOW"
    assert row["severity"]["authority"] == "discovery_suggestion"
    # The metadata assessment is preserved, but the authority label says where
    # it came from: discovery metadata, not an independent verification.
    assert row["severity_assessment"]["grade"] == "critical"
    assert row["severity_assessment"]["authority"] == "discovery_metadata"


def test_unverified_finding_is_its_own_bucket_and_status() -> None:
    f = _finding("f", raw_severity="HIGH", grade=None)
    ctx = AnalysisContext(task=_task(), findings=[f])
    content = generate_report(ctx)
    row = content["findings"][0]
    assert row["severity_assessment"]["grade"] == "unassessed"
    assert row["status_authority"] == "discovery"
    assert row["reasoning"]["status"] == "unverified"
    # Even though raw severity is HIGH, the statistic bucket is UNVERIFIED.
    dist = content["summary"]["findings_by_severity"]
    assert dist["UNVERIFIED"] == 1
    assert dist["HIGH"] == 0
    assert dist["UNKNOWN"] == 0

