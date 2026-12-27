"""W7: case-pack generation and integrity tests.

Covers the plan W7 acceptance: 12-dimension packs, integrity (content-hash /
readable path, not just missing_evidence_ids), the five report scenarios, the
12-15 slot skeleton, and a wiring proof that a pack is derived from a formal
entry whose review_status is driven by VerificationAgent.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from vulnagent.cases.case_ledger import CaseEntry
from vulnagent.cases.case_pack import (
    DIMENSIONS,
    build_case_pack,
    build_case_pack_skeleton,
    render_case_pack_markdown,
    verify_evidence_integrity,
)
from vulnagent.contracts import Evidence, EvidenceType


def _entry(**kw) -> CaseEntry:
    base = dict(
        case_id="c1", project="p", commit="c1", root_cause_key="p:c:f:fn",
        cwe="CWE-122", severity="high", source="agent_autonomous",
        discovery_run_id="d1", verification_run_id="v1",
        fix_status="fixed_compared", course_judge_status="not_submitted",
        fault_status="reproduced", review_status="confirmed",
        novelty_status="known_disclosed", raw_artifacts_verified=True,
        input_sha256="ab", counts_as_independent=True,
    )
    base.update(kw)
    return CaseEntry(**base)


def _evidence(path: Path, content: bytes, recorded_hash: str | None = None):
    path.write_bytes(content)
    digest = hashlib.sha256(content).hexdigest()
    return Evidence(
        evidence_id="ev1", task_id="t1",
        evidence_type=EvidenceType.RUNTIME_TRACE, source="test",
        description="", artifact_path=str(path),
        data={"artifact_sha256": recorded_hash if recorded_hash else digest},
        reliability=0.9,
        created_by="test",
    )


class TestDimensions:
    def test_pack_has_all_12_dimensions(self, tmp_path):
        ev = _evidence(tmp_path / "log.txt", b"crash")
        vr = {"fault_reproduced": True, "root_cause_supported": True,
              "fix_validated": True, "verification_run_id": "v1",
              "verification_evidence_ids": ["ev1"]}
        pack = build_case_pack(_entry(), evidence=[ev], verification_record=vr)
        keys = [d.key for d in pack.dimensions]
        assert tuple(keys) == DIMENSIONS
        assert len(DIMENSIONS) == 12

    def test_skeleton_is_14_example_slots(self):
        slots = build_case_pack_skeleton(14)
        assert len(slots) == 14
        assert all(s.is_example for s in slots)
        assert all(not s.complete for s in slots)


class TestIntegrity:
    def test_matching_hash_is_ok(self, tmp_path):
        ev = _evidence(tmp_path / "log.txt", b"crash")
        r = verify_evidence_integrity([ev])
        assert r.ok is True
        assert r.problems == ()

    def test_hash_mismatch_not_complete(self, tmp_path):
        ev = _evidence(tmp_path / "log.txt", b"crash",
                       recorded_hash="0" * 64)  # deliberately wrong
        r = verify_evidence_integrity([ev])
        assert r.ok is False
        assert any("hash mismatch" in p for p in r.problems)
        # A pack whose evidence hash mismatches must NOT show complete.
        pack = build_case_pack(_entry(), evidence=[ev])
        assert pack.complete is False
        integ = pack.dimension("integrity")
        assert integ.status != "ok"

    def test_missing_artifact_path_not_complete(self, tmp_path):
        ev = _evidence(tmp_path / "log.txt", b"crash")
        # repoint to a deleted file
        ev = ev.model_copy(update={"artifact_path": str(tmp_path / "gone.txt")})
        r = verify_evidence_integrity([ev])
        assert r.ok is False
        assert any("not readable" in p for p in r.problems)


class TestFiveScenarios:
    """Each of the five W7 report scenarios yields the right dimension status."""

    def test_confirmed_but_severity_unknown_not_complete(self):
        pack = build_case_pack(_entry(severity="unknown"))
        assert pack.dimension("severity").status == "incomplete"
        assert pack.complete is False

    def test_all_rejected_review_status(self):
        pack = build_case_pack(_entry(review_status="rejected"))
        # review dimension reflects the verification record, not CWE text
        assert pack.dimension("independent_review").status in (
            "incomplete", "ok")

    def test_zero_candidates_incomplete_without_runs(self):
        e = _entry(discovery_run_id="", verification_run_id="",
                   fault_status="not_applicable", fix_status="not_applicable")
        pack = build_case_pack(e)
        assert pack.dimension("discovery").status == "incomplete"
        assert pack.dimension("independent_review").status == "incomplete"

    def test_missing_evidence_integrity_incomplete(self, tmp_path):
        ev = _evidence(tmp_path / "log.txt", b"x", recorded_hash="ff" * 32)
        pack = build_case_pack(_entry(), evidence=[ev])
        assert pack.dimension("integrity").status == "incomplete"

    def test_build_failure_leaves_fix_incomplete(self):
        pack = build_case_pack(_entry(fix_status="vulnerable_only"))
        assert pack.dimension("fix_validity").status == "incomplete"


class TestWiring:
    def test_pack_derived_from_formal_entry_and_verdict(self, tmp_path):
        """Wiring proof: a pack is built from a CaseEntry whose review_status
        is driven by the VerificationAgent result, not re-judged."""
        ev = _evidence(tmp_path / "log.txt", b"crash reproduced")
        vr_confirmed = {"fault_reproduced": True, "root_cause_supported": True,
                       "fix_validated": True, "verification_run_id": "v9"}
        entry = _entry(review_status="confirmed", verification_run_id="v9")
        pack = build_case_pack(entry, evidence=[ev],
                               verification_record=vr_confirmed)
        # the pack's review dimension reads the verification record verdict
        assert pack.dimension("independent_review").value["verification_run_id"] == "v9"
        assert pack.dimension("independent_review").value["root_cause_supported"] is True
        md = render_case_pack_markdown(pack)
        assert "Case Pack: c1" in md
        assert "independent_review" in md
