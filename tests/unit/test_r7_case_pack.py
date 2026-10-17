"""R7 acceptance: CasePack integrity catches tamper classes.

* input replacement / source replacement (hash mismatch) -> incomplete
* same-ID content conflict -> incomplete
* unreadable file -> incomplete
* missing sealed hash -> incomplete (NOT counted as match)
* materials complete -> complete
* run_id without a proven entry -> incomplete; fault without independent
  review -> incomplete.
"""
from __future__ import annotations

import hashlib

from vulnagent.cases.case_pack import (
    build_case_pack_from_context,
    verify_evidence_integrity,
)
from vulnagent.contracts import (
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


def _ev(path, content, recorded=None, eid="ev1"):
    path.write_bytes(content)
    digest = hashlib.sha256(content).hexdigest()
    return Evidence(
        evidence_id=eid, task_id="t1",
        evidence_type=EvidenceType.CRASH_LOG, source="test",
        description="", artifact_path=str(path),
        data={"artifact_sha256": recorded if recorded else digest},
        reliability=0.9, created_by="test",
    )


def _finding(**meta):
    return VulnerabilityCandidate(
        vulnerability_id="cand-1", task_id="t1", title="Possible overflow",
        vulnerability_type="CWE-787", cwe_id="CWE-787",
        description="h", target_id="libx",
        location=VulnerabilityLocation(file_path="x.c", function_name="parse"),
        source_agent="test", confidence=0.5,
        metadata={
            "severity_assessment": {
                "grade": "high", "evidence_based": True,
                "rationale": ["observed controlled write crash"],
                "facts": {},
            },
            "root_cause_identity": {"dedup_key": "libx::x.c::parse::write::CWE-787"},
            "run_id": "run-d1",
            **meta,
        },
    )


def _verdict(**record):
    return VerificationResult(
        vulnerability_id="cand-1", task_id="t1",
        status=VulnerabilityStatus.CONFIRMED, confidence=0.9,
        rationale="independent replay reproduced",
        evidence_ids=["ev1"],
        metadata={
            "verification_record": {
                "fault_reproduced": True, "root_cause_supported": True,
                "fix_validated": False, **record,
            },
            "independent_run_id": "run-v1",
        },
    )


class TestIntegrityTamper:
    def test_content_mismatch_is_tamper(self, tmp_path):
        ev = _ev(tmp_path / "log.txt", b"crash", recorded="0" * 64)
        r = verify_evidence_integrity([ev])
        assert r.ok is False
        assert any("hash mismatch" in p for p in r.problems)

    def test_unreadable_artifact_fails(self, tmp_path):
        ev = _ev(tmp_path / "log.txt", b"crash")
        ev = ev.model_copy(update={"artifact_path": str(tmp_path / "gone.txt")})
        r = verify_evidence_integrity([ev])
        assert r.ok is False
        assert any("not readable" in p for p in r.problems)

    def test_missing_sealed_hash_not_a_match(self, tmp_path):
        (tmp_path / "log.txt").write_bytes(b"crash")
        ev = Evidence(
            evidence_id="ev1", task_id="t1",
            evidence_type=EvidenceType.CRASH_LOG, source="test",
            description="", artifact_path=str(tmp_path / "log.txt"),
            data={}, reliability=0.9, created_by="test",
        )
        r = verify_evidence_integrity([ev])
        assert r.ok is False
        assert any("content hash not sealed" in p for p in r.problems)

    def test_same_id_content_conflict(self, tmp_path):
        e1 = _ev(tmp_path / "a.txt", b"content-a", eid="ev-dup")
        e2 = _ev(tmp_path / "b.txt", b"content-b", eid="ev-dup")
        r = verify_evidence_integrity([e1, e2])
        assert r.ok is False
        assert any("differs" in p or "conflict" in p for p in r.problems)

    def test_clean_artifacts_ok(self, tmp_path):
        ev = _ev(tmp_path / "log.txt", b"crash reproduced")
        r = verify_evidence_integrity([ev])
        assert r.ok is True
        assert r.problems == ()


class TestContextPack:
    def test_complete_materials_build_complete_pack(self, tmp_path):
        ev = _ev(tmp_path / "log.txt", b"crash")
        pack = build_case_pack_from_context(
            _finding(), _verdict(), [ev], task=None,
        )
        assert pack.dimension("valid_entry").status == "ok"
        assert pack.dimension("independent_review").status == "ok"
        assert pack.dimension("severity").status == "ok"
        assert pack.dimension("integrity").status == "ok"

    def test_run_id_without_reproduced_entry_incomplete(self):
        # discovery run id present but no independent reproduction -> entry not proven
        v = VerificationResult(
            vulnerability_id="cand-1", task_id="t1",
            status=VulnerabilityStatus.UNCERTAIN, confidence=0.3,
            rationale="", evidence_ids=[],
            metadata={"verification_record": {
                "fault_reproduced": False, "root_cause_supported": False}},
        )
        pack = build_case_pack_from_context(_finding(), v, [], task=None)
        assert pack.dimension("valid_entry").status == "incomplete"
        assert pack.dimension("independent_review").status == "incomplete"

    def test_unassessed_severity_incomplete(self):
        f = _finding()
        f.metadata["severity_assessment"] = {"grade": "unknown"}
        pack = build_case_pack_from_context(f, _verdict(), [], task=None)
        assert pack.dimension("severity").status == "incomplete"

    def test_tampered_evidence_makes_integrity_incomplete(self, tmp_path):
        ev = _ev(tmp_path / "log.txt", b"crash", recorded="0" * 64)
        pack = build_case_pack_from_context(
            _finding(), _verdict(), [ev], task=None,
        )
        assert pack.dimension("integrity").status == "incomplete"
        assert pack.complete is False
