"""R7 acceptance: formal consumption -- verdict -> finding metadata -> report.

* The deterministic verifier seals ``severity_assessment`` and
  ``root_cause_identity`` on every verdict.
* The report projects the evidence-based rationale, the independent root-cause
  count and the per-finding case-pack integrity conclusion (a real consumer,
  not an isolated module).
* A FAILED task's report concludes ``task_failed`` (never embeds "reporting").
"""
from __future__ import annotations

import asyncio
import hashlib

from vulnagent.contracts import (
    AnalysisContext,
    Evidence,
    EvidenceType,
    ReportRequest,
    Task,
    Target,
    TargetType,
    VulnerabilityCandidate,
    VulnerabilityLocation,
    VulnerabilityStatus,
    VerificationContext,
)
from vulnagent.report.generator import generate_report
from vulnagent.verification.evidence_verifier import EvidenceVerifier


def _crash_evidence(tmp_path, eid="ev-crash"):
    p = tmp_path / "crash.log"
    p.write_text("==ERROR: AddressSanitizer: heap-buffer-overflow WRITE\n",
                 encoding="utf-8")
    digest = hashlib.sha256(p.read_bytes()).hexdigest()
    return Evidence(
        evidence_id=eid, task_id="t1",
        evidence_type=EvidenceType.CRASH_LOG, source="discovery",
        description="asan", artifact_path=str(p),
        data={"artifact_sha256": digest, "run_id": "run-d1"},
        reliability=0.9, created_by="discovery",
    )


def _finding():
    return VulnerabilityCandidate(
        vulnerability_id="cand-1", task_id="t1", title="Possible overflow",
        vulnerability_type="CWE-787", cwe_id="CWE-787",
        description="h", target_id="libx",
        location=VulnerabilityLocation(file_path="x.c", function_name="parse"),
        source_agent="discovery", confidence=0.5,
        metadata={"expected_access": "write", "root_cause_key":
                  "heap-buffer-overflow | parse"},
    )


class TestVerdictSealsAssessment:
    def test_verdict_carries_severity_and_root_cause(self, tmp_path):
        ev = _crash_evidence(tmp_path)
        cand = _finding()
        cand.evidence_ids = [ev.evidence_id]
        verifier = EvidenceVerifier(artifact_root=tmp_path,
                                    enforce_artifact_identity=True)
        ctx = VerificationContext(task_id="t1", evidence=[ev])
        verdict = asyncio.run(verifier.verify(cand, ctx))
        sa = verdict.metadata.get("severity_assessment")
        rci = verdict.metadata.get("root_cause_identity")
        assert isinstance(sa, dict) and sa.get("grade") == "high"
        assert isinstance(rci, dict) and rci.get("dedup_key")
        # A runtime proof on a write primitive must not be left unknown.
        assert sa["evidence_based"] is True


class TestReportProjection:
    def _task(self, status=VulnerabilityStatus.CANDIDATE):
        t = Task(task_id="t1", target=Target(
            target_id="libx", path="/x", target_type=TargetType.SOURCE,
            language="c"))
        return t

    def test_report_projects_assessment_and_dedup(self, tmp_path):
        ev = _crash_evidence(tmp_path)
        cand = _finding()
        cand.evidence_ids = [ev.evidence_id]
        # Simulate the VerificationAgent propagation onto the finding metadata.
        cand.metadata["severity_assessment"] = {
            "grade": "high", "evidence_based": True,
            "rationale": ["observed controlled write crash"], "facts": {},
        }
        cand.metadata["root_cause_identity"] = {
            "dedup_key": "libx::x.c::parse::write::CWE-787"}
        ctx = AnalysisContext(
            task=self._task(), findings=[cand], evidence=[ev], verifications=[],
        )
        report = generate_report(ctx)
        assert report["summary"]["independent_root_cause_count"] == 1
        f0 = report["findings"][0]
        assert f0["severity_assessment"]["grade"] == "high"
        assert f0["severity_assessment"]["evidence_based"] is True
        assert "case_pack" in f0
        assert f0["case_pack"]["integrity"] is not None

    def test_failed_task_report_concludes_task_failed(self, tmp_path):
        ev = _crash_evidence(tmp_path)
        cand = _finding()
        cand.evidence_ids = [ev.evidence_id]
        task = Task(task_id="t1", target=Target(
            target_id="libx", path="/x", target_type=TargetType.SOURCE,
            language="c"), status="failed", error="build failed")
        ctx = AnalysisContext(task=task, findings=[cand], evidence=[ev],
                              verifications=[])
        report = generate_report(ctx)
        rs = report["risk_summary"]
        assert rs["conclusion"] == "task_failed"
        # A failed task must not be worded as a completed/active analysis.
        assert "失败终止" in rs["headline"]
