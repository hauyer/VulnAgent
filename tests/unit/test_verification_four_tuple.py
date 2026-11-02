"""Section 4-D: four-tuple verification record tests.

These pin the new semantics where ``fault_reproduced``, ``root_cause_supported``,
``fix_validated`` and ``course_judge_status`` are recorded separately on an
internal ``VerificationRecord`` and only the ALL-TRUE combination promotes to
``CONFIRMED``.
"""

from __future__ import annotations

import asyncio
import hashlib
from pathlib import Path

import pytest

from vulnagent.contracts import (
    Evidence,
    EvidenceType,
    VerificationContext,
    VulnerabilityCandidate,
    VulnerabilityLocation,
    VulnerabilityStatus,
)
from vulnagent.sandbox.compiler import CompileResult
from vulnagent.verification.evidence_verifier import EvidenceVerifier
from vulnagent.verification.replay_verifier import (
    ReplayVerifier,
    RunOutcome,
)
from vulnagent.verification.verification_record import VerificationRecord


ASAN_CRASH = (
    "==ERROR: AddressSanitizer: heap-buffer-overflow on address "
    "0x6020000000f8 at pc 0x...\n"
    "WRITE of size 16 at 0x...\n"
    "#0 0x7ff in vulnerable_func [vuln.c:42]\n"
    "ABORTING\n"
)

ASAN_CLEAN = "clean run\n"


def _candidate(cwe: str = "CWE-122", evidence_ids=None) -> VulnerabilityCandidate:
    return VulnerabilityCandidate(
        vulnerability_id="cand-four-1",
        task_id="t-four",
        title="heap overflow",
        vulnerability_type=cwe,
        cwe_id=cwe,
        description="hypothesis",
        target_id="internal-demo",
        location=VulnerabilityLocation(
            file_path="vuln.c", function_name="vulnerable_func", line_start=42,
        ),
        source_agent="research.reflexion",
        source_type="research",
        confidence=0.5,
        status=VulnerabilityStatus.CANDIDATE,
        evidence_ids=evidence_ids or ["ev-discovery-1", "ev-discovery-2"],
    )


class _Compiles:
    def __init__(self):
        self.calls = []

    def __call__(self, sources, output_path):
        self.calls.append(sources)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_bytes(b"MZ")
        return CompileResult(compiled=True, binary_path=str(output_path))


class _Runs:
    def __init__(self, outcomes):
        self.outcomes = outcomes

    def __call__(self, binary, input_path, work_dir):
        key = binary.parent.name
        return self.outcomes.get(key, RunOutcome(False, False, 0, ""))


def _make_cfg(tmp_path, **overrides):
    vuln = tmp_path / "vuln.c"
    fix = tmp_path / "fix.c"
    inp = tmp_path / "trigger.bin"
    vuln.write_text("vuln-source", encoding="utf-8")
    fix.write_text("fixed-source", encoding="utf-8")
    inp.write_bytes(b"\x41" * 32)
    cfg = {
        "vuln_sources": [str(vuln)],
        "fixed_sources": [str(fix)],
        "input_path": str(inp),
        "expected_signature": "heap-buffer-overflow",
        "fixed_commit": "demo-fix",
        "discovery_run_id": "discovery-run-abc",
        "expected_location": "vuln.c:42:vulnerable_func",
        # Stage D: valid sourced harness + declared behavior oracle on fix.
        "harness_validity": {
            "build_valid": True,
            "preconditions_ok": True,
            "input_reached_entry": True,
            "smoke": "smoke_ok",
        },
        "behavior_oracles": [
            {"oracle_type": "exit_code", "allowed_codes": [0]},
        ],
    }
    cfg.update(overrides)
    return cfg


def _run_verify(candidate, cfg, runs, compiles=None, work_root=None):
    context = VerificationContext(task_id="t-four", metadata={"replay_config": cfg})
    verifier = ReplayVerifier(
        compile_fn=compiles or _Compiles(),
        run_fn=runs,
        work_root=work_root,
    )
    return asyncio.run(verifier.verify(candidate, context))


class TestFourTuple:
    def test_fault_and_fix_without_root_cause_observation_is_not_confirmed(self):
        record = VerificationRecord(
            candidate_id="candidate-root-unknown",
            discovery_run_id="discovery-run",
            verification_run_id="verification-run",
            fault_reproduced=True,
            root_cause_supported=None,
            fix_validated=True,
        )

        assert record.verdict_label() == "root_cause_unavailable"

    def test_fault_reproduced_fix_still_crashes_not_confirmed(self, tmp_path):
        cfg = _make_cfg(tmp_path)
        runs = _Runs({
            "vuln": RunOutcome(True, False, 1, ASAN_CRASH),
            "fixed": RunOutcome(True, False, 1, ASAN_CRASH),
        })
        result = _run_verify(_candidate(), cfg, runs, work_root=tmp_path)
        assert result.status is VulnerabilityStatus.UNCERTAIN
        rec = result.metadata["verification_record"]
        assert rec["fault_reproduced"] is True
        assert rec["root_cause_supported"] is True
        assert rec["fix_validated"] is False
        assert rec["verdict_label"] == "fault_reproduced_fix_unvalidated"

    def test_fault_reproduced_fix_passes_confirmed(self, tmp_path):
        cfg = _make_cfg(tmp_path)
        # R3/P0-D: inject a legal regression sample so the fix-validity gate can
        # credit normal-function retention; otherwise fixed-clean -> UNCERTAIN.
        legal = tmp_path / "legal.bin"; legal.write_bytes(b"legal regression")
        cfg = {**cfg, "legal_inputs": [str(legal)]}
        runs = _Runs({
            "vuln": RunOutcome(True, False, 1, ASAN_CRASH),
            "fixed": RunOutcome(True, False, 0, ASAN_CLEAN),
        })
        result = _run_verify(_candidate(), cfg, runs, work_root=tmp_path)
        assert result.status is VulnerabilityStatus.CONFIRMED
        rec = result.metadata["verification_record"]
        assert rec["fault_reproduced"] is True
        assert rec["root_cause_supported"] is True
        assert rec["fix_validated"] is True
        assert rec["verdict_label"] == "reproduced_and_fixed"

    def test_not_reproduced_rejected(self, tmp_path):
        cfg = _make_cfg(tmp_path)
        runs = _Runs({"vuln": RunOutcome(True, False, 0, "clean")})
        result = _run_verify(_candidate(), cfg, runs, work_root=tmp_path)
        assert result.status is VulnerabilityStatus.REJECTED
        rec = result.metadata["verification_record"]
        assert rec["fault_reproduced"] is False
        assert rec["verdict_label"] == "not_reproduced"

    def test_root_cause_mismatch(self, tmp_path):
        # Crash signature CWE-416 (UAF) but candidate claims CWE-122 (heap OOB).
        # Exact CWE mismatch -> root_cause_supported=False.
        cfg = _make_cfg(tmp_path)
        uaf = (
            "==ERROR: AddressSanitizer: heap-use-after-free on address ...\n"
            "#0 0x7ff in other_func [other.c:10]\n"
            "ABORTING\n"
        )
        runs = _Runs({"vuln": RunOutcome(True, False, 1, uaf)})
        result = _run_verify(_candidate(cwe="CWE-122"), cfg, runs, work_root=tmp_path)
        assert result.status is VulnerabilityStatus.REJECTED
        rec = result.metadata["verification_record"]
        assert rec["root_cause_supported"] is False
        assert rec["verdict_label"] == "root_cause_unconfirmed"

    def test_input_sha256_mismatch(self, tmp_path):
        # Record a bogus input_sha256; the on-disk input will not match.
        cfg = _make_cfg(tmp_path, input_sha256="0" * 16)
        runs = _Runs({"vuln": RunOutcome(True, False, 1, ASAN_CRASH)})
        result = _run_verify(_candidate(), cfg, runs, work_root=tmp_path)
        # Identity binding fails -> UNCERTAIN, input_identity_mismatch.
        assert result.status is VulnerabilityStatus.UNCERTAIN
        assert result.metadata["failure_classification"] == "input_identity_mismatch"
        record = result.metadata["verification_record"]
        assert record["fault_reproduced"] is None
        assert record["verdict_label"] == "verification_unavailable"

    def test_verification_evidence_independent(self, tmp_path):
        discovery_ids = ["ev-discovery-1", "ev-discovery-2"]
        cand = _candidate(evidence_ids=discovery_ids)
        cfg = _make_cfg(tmp_path)
        runs = _Runs({
            "vuln": RunOutcome(True, False, 1, ASAN_CRASH),
            "fixed": RunOutcome(True, False, 0, ASAN_CLEAN),
        })
        result = _run_verify(cand, cfg, runs, work_root=tmp_path)
        # Verification result carries FRESH verification evidence ids, not the
        # discovery-side ids.
        returned = set(result.evidence_ids)
        discovery_set = set(discovery_ids)
        assert returned.isdisjoint(discovery_set), \
            f"verification reused discovery ids: {returned & discovery_set}"
        assert all(eid.startswith("verify-") for eid in returned)
        rec = result.metadata["verification_record"]
        assert rec["verification_run_id"] in rec["verification_evidence_ids"][0]

    def test_course_judge_not_auto_pass(self, tmp_path):
        cfg = _make_cfg(tmp_path)
        runs = _Runs({
            "vuln": RunOutcome(True, False, 1, ASAN_CRASH),
            "fixed": RunOutcome(True, False, 0, ASAN_CLEAN),
        })
        result = _run_verify(_candidate(), cfg, runs, work_root=tmp_path)
        rec = result.metadata["verification_record"]
        # Course judge is NEVER auto-set to "passed" by the system; it defaults
        # to "not_judged" (the external course judge owns that verdict).
        assert rec["course_judge_status"] == "not_judged"

    def test_evidence_modified_detected(self, tmp_path):
        # EvidenceVerifier with enforce_artifact_identity=True: an evidence
        # that records a sha256 but whose file content has been edited must
        # fail the artifact check (downgrade to UNCERTAIN).
        log_path = tmp_path / "crash.log"
        log_path.write_text("original crash log\n", encoding="utf-8")
        recorded_sha = hashlib.sha256(
            log_path.read_bytes()
        ).hexdigest()
        ev = Evidence(
            evidence_id="ev-verify-1",
            task_id="t-four",
            evidence_type=EvidenceType.CRASH_LOG,
            source="replay",
            description="crash log",
            artifact_path=str(log_path),
            data={"run_id": "discovery-run-abc", "artifact_sha256": recorded_sha},
            reliability=0.95,
            created_by="replay",
        )
        cand = VulnerabilityCandidate(
            vulnerability_id="cand-ev-1",
            task_id="t-four",
            title="crash",
            vulnerability_type="CWE-122",
            cwe_id="CWE-122",
            description="d",
            target_id="t",
            location=VulnerabilityLocation(file_path="a.c", function_name="f"),
            source_agent="replay",
            source_type="replay",
            confidence=0.9,
            evidence_ids=["ev-verify-1"],
        )
        # Tamper with the file AFTER the evidence was sealed.
        log_path.write_text("EVIL EDITED CONTENT\n", encoding="utf-8")
        verifier = EvidenceVerifier(
            enforce_artifact_identity=True,
            artifact_root=str(tmp_path),
        )
        ctx = VerificationContext(task_id="t-four", evidence=[ev])
        result = asyncio.run(verifier.verify(cand, ctx))
        # Content hash mismatch -> artifact unresolved -> UNCERTAIN (not CONFIRMED).
        assert result.status is VulnerabilityStatus.UNCERTAIN
        assert any("content_tampered" in p for p in
                   result.metadata.get("missing_artifacts", []))
