"""Stage-D acceptance: CasePack identity validation has ONE fact source.

The report must NOT substitute the task id for a run id.  It must separately:

* bind every evidence to THIS task (evidence.task_id == task.task_id);
* bind discovery-role artifact evidence to the discovery run sealed on the
  finding (``metadata.run_id``);
* bind verification-role artifact evidence to the INDEPENDENT verification run
  (``verification.metadata.independent_run_id``) -- a discovery run id must
  never be reused as the verification run id;
* fail explicitly on missing run ids, mismatches, task-id mismatch, or
  same-id content conflicts.
"""
from __future__ import annotations

import hashlib

from vulnagent.contracts import (
    AnalysisContext,
    Evidence,
    EvidenceType,
    Task,
    Target,
    TargetType,
    VulnerabilityCandidate,
    VulnerabilityLocation,
    VulnerabilityStatus,
    VerificationResult,
)
from vulnagent.report.generator import generate_report


def _artifact_ev(tmp_path, eid, *, run_id, task_id="t1", content=b"crash"):
    p = tmp_path / f"{eid}.log"
    p.write_bytes(content)
    digest = hashlib.sha256(content).hexdigest()
    data = {"artifact_sha256": digest}
    if run_id is not None:
        data["run_id"] = run_id
    return Evidence(
        evidence_id=eid, task_id=task_id,
        evidence_type=EvidenceType.CRASH_LOG, source="test",
        description="", artifact_path=str(p), data=data,
        reliability=0.9, created_by="test",
    )


def _finding(**meta):
    return VulnerabilityCandidate(
        vulnerability_id="cand-1", task_id="t1", title="Possible overflow",
        vulnerability_type="CWE-787", cwe_id="CWE-787",
        description="h", target_id="libx",
        location=VulnerabilityLocation(file_path="x.c", function_name="parse"),
        source_agent="test", confidence=0.5,
        evidence_ids=["ev-disc"],
        metadata={
            "severity_assessment": {"grade": "high", "evidence_based": True,
                                    "rationale": ["controlled write crash"], "facts": {}},
            "root_cause_identity": {"dedup_key": "libx::x.c::parse::write::CWE-787"},
            "run_id": "run-d1",
            **meta,
        },
    )


def _verdict(**vmeta):
    return VerificationResult(
        vulnerability_id="cand-1", task_id="t1",
        status=VulnerabilityStatus.CONFIRMED, confidence=0.9,
        rationale="independent replay reproduced",
        evidence_ids=["ev-ver"],
        metadata={
            "verification_record": {"fault_reproduced": True, "root_cause_supported": True,
                                    "fix_validated": False},
            "independent_run_id": "run-v1",
            **vmeta,
        },
    )


def _task():
    return Task(task_id="t1", target=Target(
        target_id="libx", path="/x", target_type=TargetType.SOURCE, language="c"))


def _case_pack(content):
    return content["findings"][0]["case_pack"]


def test_clean_role_bound_evidence_validates(tmp_path) -> None:
    ev_disc = _artifact_ev(tmp_path, "ev-disc", run_id="run-d1")
    ev_ver = _artifact_ev(tmp_path, "ev-ver", run_id="run-v1")
    ctx = AnalysisContext(
        task=_task(), findings=[_finding()],
        evidence=[ev_disc, ev_ver], verifications=[_verdict()],
    )
    pack = _case_pack(generate_report(ctx))
    # Regression guard: evidence run ids DIFFER from the task id -- this must
    # NOT be treated as a conflict (the old code passed task_id as run_id).
    assert pack["validated"] is True, pack["validation_problems"]
    assert pack["validation_problems"] == []


def test_evidence_task_id_mismatch_is_rejected(tmp_path) -> None:
    ev_disc = _artifact_ev(tmp_path, "ev-disc", run_id="run-d1", task_id="OTHER")
    ev_ver = _artifact_ev(tmp_path, "ev-ver", run_id="run-v1")
    ctx = AnalysisContext(
        task=_task(), findings=[_finding()],
        evidence=[ev_disc, ev_ver], verifications=[_verdict()],
    )
    pack = _case_pack(generate_report(ctx))
    assert pack["validated"] is False
    assert any("task identity mismatch" in p for p in pack["validation_problems"])


def test_discovery_run_id_conflict_is_rejected(tmp_path) -> None:
    ev_disc = _artifact_ev(tmp_path, "ev-disc", run_id="run-WRONG")
    ev_ver = _artifact_ev(tmp_path, "ev-ver", run_id="run-v1")
    ctx = AnalysisContext(
        task=_task(), findings=[_finding()],
        evidence=[ev_disc, ev_ver], verifications=[_verdict()],
    )
    pack = _case_pack(generate_report(ctx))
    assert pack["validated"] is False
    assert any("discovery run identity conflict" in p for p in pack["validation_problems"])


def test_discovery_run_not_reused_as_verification_run(tmp_path) -> None:
    # The verification evidence carries the DISCOVERY run id: the independent
    # verification run id must differ and a mismatch must be flagged.
    ev_disc = _artifact_ev(tmp_path, "ev-disc", run_id="run-d1")
    ev_ver = _artifact_ev(tmp_path, "ev-ver", run_id="run-d1")  # reused!
    ctx = AnalysisContext(
        task=_task(), findings=[_finding()],
        evidence=[ev_disc, ev_ver], verifications=[_verdict()],
    )
    pack = _case_pack(generate_report(ctx))
    assert pack["validated"] is False
    assert any("verification run identity conflict" in p for p in pack["validation_problems"])


def test_artifact_evidence_missing_run_id_is_rejected(tmp_path) -> None:
    ev_disc = _artifact_ev(tmp_path, "ev-disc", run_id=None)
    ev_ver = _artifact_ev(tmp_path, "ev-ver", run_id="run-v1")
    ctx = AnalysisContext(
        task=_task(), findings=[_finding()],
        evidence=[ev_disc, ev_ver], verifications=[_verdict()],
    )
    pack = _case_pack(generate_report(ctx))
    assert pack["validated"] is False
    assert any("missing data['run_id']" in p for p in pack["validation_problems"])


def test_unknown_verification_run_id_is_not_silent_pass(tmp_path) -> None:
    # Finding sealed no independent verification run id at all, yet it has
    # verification artifact evidence: identity is unverifiable -> explicit
    # failure, never a silent pass.
    ev_disc = _artifact_ev(tmp_path, "ev-disc", run_id="run-d1")
    ev_ver = _artifact_ev(tmp_path, "ev-ver", run_id="run-v1")
    verdict = _verdict()
    verdict.metadata.pop("independent_run_id")
    ctx = AnalysisContext(
        task=_task(), findings=[_finding()],
        evidence=[ev_disc, ev_ver], verifications=[verdict],
    )
    pack = _case_pack(generate_report(ctx))
    assert pack["validated"] is False
    assert any("verification_run_id" in p for p in pack["validation_problems"])
