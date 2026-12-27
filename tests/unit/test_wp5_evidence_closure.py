"""WP5 composition tests: the unified discovery artifact and independent
verification closure.

These tests pin the end-to-end chain with injected compile/run ports (no real
target, container, model or benchmark is executed):

    discovery Evidence (input + crash log, hash-bound)
      -> VulnerabilityCandidate (CANDIDATE only, referencing the evidence ids)
      -> immutable ReplayJob (hash-bound input/sources)
      -> independent ReplayVerifier second execution
      -> generated replay-log Evidence refluxed via VerificationAgent
      -> verdict whose referenced ids all resolve.

Acceptance matrix (architecture_repair_plan_2026-10-16.md §WP5):
  * discovery emits CANDIDATE, never CONFIRMED;
  * crash input/log/location land as formal Evidence BEFORE the candidate
    references them and before the ReplayJob is built;
  * wrong-task evidence and same-ID content conflicts are rejected;
  * input/source version swaps are detected before any rebuild;
  * a fixed version that is missing, fails to compile, or still crashes never
    confirms a fix;
  * a real no-fault run (clean exit) is never confused with an environment
    block (build/timeout).
"""

from __future__ import annotations

import asyncio
import hashlib
from pathlib import Path

import pytest

from vulnagent.agents.verification_agent import VerificationAgent
from vulnagent.contracts import (
    AnalysisContext,
    Evidence,
    EvidenceType,
    Target,
    TargetType,
    TaskStatus,
    VulnerabilityCandidate,
    VulnerabilityLocation,
    VulnerabilityStatus,
)
from vulnagent.core.task_manager import InMemoryTaskManager
from vulnagent.sandbox.compiler import CompileResult
from vulnagent.verification.candidate_adapter import evidence_items_to_contracts
from vulnagent.verification.evidence_verifier import EvidenceVerifier
from vulnagent.verification.replay_backed_verifier import ReplayBackedVerifier
from vulnagent.verification.replay_job_builder import build_replay_job
from vulnagent.verification.replay_verifier import ReplayVerifier, RunOutcome


ASAN_CRASH = (
    "==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x...\n"
    "WRITE of size 1 at 0x... thread T0\n"
    "    #0 0x7ff in strcpy vuln.c:12:5\n"
    "ABORTING\n"
)


def _full_sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class _Compiles:
    def __init__(self, fixed_fails: bool = False) -> None:
        self.fixed_fails = fixed_fails
        self.calls: list[Path] = []

    def __call__(self, sources: list[Path], output_path: Path) -> CompileResult:
        self.calls.append(output_path)
        if self.fixed_fails and output_path.parent.name == "fixed":
            return CompileResult(compiled=False, reason="fixed sources do not compile")
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_bytes(b"MZ")
        return CompileResult(compiled=True, binary_path=str(output_path))


class _Runs:
    def __init__(self, vuln: RunOutcome, fixed: RunOutcome | None = None) -> None:
        self.vuln = vuln
        self.fixed = fixed

    def __call__(self, binary: Path, input_path: Path, work_dir: Path) -> RunOutcome:
        if binary.parent.name == "fixed" and self.fixed is not None:
            return self.fixed
        return self.vuln


def _discovery_evidence(tmp_path: Path, task_id: str) -> tuple[Evidence, Evidence, Path, Path]:
    """Build formal discovery Evidence (input + crash log) with hash identity,
    exactly as automation/discovery.py does -- BEFORE any candidate exists."""
    input_path = tmp_path / "crash-input.bin"
    log_path = tmp_path / "round-0.log"
    input_path.write_bytes(b"\x41" * 40)
    log_path.write_text(ASAN_CRASH, encoding="utf-8")

    input_ev = Evidence(
        evidence_id="ev-input", task_id=task_id,
        evidence_type=EvidenceType.FUZZ_INPUT, source="research.discovery",
        description="fuzz input that triggered the crash",
        artifact_path=str(input_path),
        data={"artifact_sha256": _full_sha(input_path),
              "run_id": "discovery-1",
              "provenance": {"engine": "research.discovery", "run_id": "discovery-1"}},
        reliability=0.8, created_by="research.discovery",
    )
    crash_ev = Evidence(
        evidence_id="ev-crash", task_id=task_id,
        evidence_type=EvidenceType.CRASH_LOG, source="research.discovery",
        description="sanitizer crash log",
        artifact_path=str(log_path),
        data={"artifact_sha256": _full_sha(log_path),
              "run_id": "discovery-1",
              "provenance": {"engine": "research.discovery", "run_id": "discovery-1"}},
        reliability=0.9, created_by="research.discovery",
    )
    return input_ev, crash_ev, input_path, log_path


def _candidate(tmp_path: Path, task_id: str, input_ev: Evidence, crash_ev: Evidence,
               *, with_fixed: bool = True,
               legal_inputs: list | None = None) -> tuple[VulnerabilityCandidate, Path, Path, Path]:
    """Build a CANDIDATE referencing the already-sealed discovery Evidence and a
    hash-bound ReplayJob."""
    vuln_src = tmp_path / "vuln.c"
    fix_src = tmp_path / "fixed.c"
    input_path = tmp_path / "crash-input.bin"
    vuln_src.write_text("// vulnerable", encoding="utf-8")
    if with_fixed:
        fix_src.write_text("// fixed", encoding="utf-8")
    fixed_sources = [str(fix_src)] if with_fixed else []
    job = build_replay_job(
        discovery_run_id="discovery-1", task_id=task_id,
        vulnerability_id="cand-1", target_id="target-1",
        vuln_sources=[str(vuln_src)], fixed_sources=fixed_sources,
        fixed_commit="fix-1" if with_fixed else "",
        input_path=str(input_path), expected_signature="heap-buffer-overflow",
        expected_location="vuln.c:12", expected_access="write",
        discovery_log_path=str(tmp_path / "round-0.log"),
        legal_inputs=[str(p) for p in legal_inputs] if legal_inputs else None,
    )
    ctx = job.to_replay_context_dict()
    # Stage D: sourced VALID harness + declared exit-code behavior oracle on the
    # fix, so a cleanly-fixed build can reach CONFIRMED; identity/environment
    # gates above still fire before this.
    ctx["harness_validity"] = {
        "build_valid": True,
        "preconditions_ok": True,
        "input_reached_entry": True,
        "smoke": "smoke_ok",
    }
    ctx["behavior_oracles"] = [
        {"oracle_type": "exit_code", "allowed_codes": [0]},
    ]
    cand = VulnerabilityCandidate(
        vulnerability_id="cand-1", task_id=task_id,
        title="possible overflow", vulnerability_type="CWE-122", cwe_id="CWE-122",
        description="hypothesis from discovery", target_id="target-1",
        location=VulnerabilityLocation(file_path="vuln.c", function_name="strcpy", line_start=12),
        source_agent="research.discovery", source_type="research", confidence=0.5,
        status=VulnerabilityStatus.CANDIDATE,
        evidence_ids=[input_ev.evidence_id, crash_ev.evidence_id],
        metadata={"replay_context": ctx},
    )
    return cand, vuln_src, fix_src, input_path


class TestDiscoveryOnlyEmitsCandidate:
    def test_candidate_is_candidate_and_references_sealed_evidence(
        self, tmp_path: Path,
    ) -> None:
        manager = InMemoryTaskManager()
        task = manager.create_task(Target(
            target_id="target-1", path=str(tmp_path), target_type=TargetType.SOURCE,
        ))
        input_ev, crash_ev, _, _ = _discovery_evidence(tmp_path, task.task_id)
        cand, _, _, _ = _candidate(tmp_path, task.task_id, input_ev, crash_ev)

        # Discovery side must never promote to CONFIRMED.
        assert cand.status is VulnerabilityStatus.CANDIDATE
        # The candidate references the evidence that was sealed first.
        assert set(cand.evidence_ids) == {input_ev.evidence_id, crash_ev.evidence_id}
        # The replay job carries hash-bound input/source identity.
        rc = cand.metadata["replay_context"]
        assert rc["input_sha256"]
        assert rc["vuln_sources_sha256"]
        assert rc["expected_signature"] == "heap-buffer-overflow"


class TestWrongTaskAndConflictRejected:
    def test_wrong_task_evidence_cannot_confirm(self, tmp_path: Path) -> None:
        """Evidence belonging to another task is unresolved by the rule layer;
        a candidate that relies on it cannot become CONFIRMED."""
        manager = InMemoryTaskManager()
        task = manager.create_task(Target(
            target_id="target-1", path=str(tmp_path), target_type=TargetType.SOURCE,
        ))
        input_ev, crash_ev, _, _ = _discovery_evidence(tmp_path, task.task_id)
        # Stamp the crash evidence as belonging to a DIFFERENT task.
        wrong = crash_ev.model_copy(update={"task_id": "task-OTHER"})
        verifier = EvidenceVerifier()
        cand, _, _, _ = _candidate(tmp_path, task.task_id, input_ev, wrong)
        from vulnagent.contracts import VerificationContext
        result = asyncio.run(verifier.verify(
            cand, VerificationContext(task_id=task.task_id, evidence=[input_ev, wrong]),
        ))
        # The wrong-task id is unresolved, so no runtime proof resolves.
        assert result.status is not VulnerabilityStatus.CONFIRMED
        assert "ev-crash" in result.metadata.get("unresolved_evidence_ids", [])

    def test_same_id_conflicting_evidence_rejected_by_agent(self, tmp_path: Path) -> None:
        """Two generated evidence DTOs sharing an ID but differing in content
        must be rejected before the context changes."""
        from vulnagent.contracts import ModuleExecutionError, VerificationResult, VulnerabilityStatus
        manager = InMemoryTaskManager()
        task = manager.create_task(Target(
            target_id="target-1", path=str(tmp_path), target_type=TargetType.SOURCE,
        ))
        input_ev, crash_ev, _, _ = _discovery_evidence(tmp_path, task.task_id)
        cand, _, _, _ = _candidate(tmp_path, task.task_id, input_ev, crash_ev)

        dup = Evidence(
            evidence_id=crash_ev.evidence_id, task_id=task.task_id,
            evidence_type=EvidenceType.CRASH_LOG, source="independent_replay",
            description="conflicting overwrite", reliability=0.9,
            created_by="independent_replay",
        )

        class _BadVerifier:
            async def verify(self, finding, context):
                return VerificationResult(
                    vulnerability_id=finding.vulnerability_id, task_id=task.task_id,
                    status=VulnerabilityStatus.UNCERTAIN, confidence=0.5,
                    rationale="fixture", evidence_ids=[crash_ev.evidence_id],
                    metadata={"generated_evidence": [dup.model_dump(mode="json")]},
                )

        context = AnalysisContext(task=task, findings=[cand], evidence=[input_ev, crash_ev])
        with pytest.raises(ModuleExecutionError, match="Conflicting"):
            asyncio.run(VerificationAgent(_BadVerifier()).run(task, context))


class TestIdentitySwapDetected:
    def test_input_swapped_refused_before_rebuild(self, tmp_path: Path) -> None:
        manager = InMemoryTaskManager()
        task = manager.create_task(Target(
            target_id="target-1", path=str(tmp_path), target_type=TargetType.SOURCE,
        ))
        input_ev, crash_ev, input_path, _ = _discovery_evidence(tmp_path, task.task_id)
        cand, _, _, _ = _candidate(tmp_path, task.task_id, input_ev, crash_ev)
        # Swap the input bytes AFTER the ReplayJob sealed them.
        input_path.write_bytes(b"SWAPPED-input-bytes")

        verifier = ReplayBackedVerifier(
            base=EvidenceVerifier(),
            replay=ReplayVerifier(
                compile_fn=_Compiles(),
                run_fn=_Runs(RunOutcome(True, False, 1, ASAN_CRASH)),
                work_root=tmp_path / "replay",
            ),
        )
        from vulnagent.contracts import VerificationContext
        result = asyncio.run(verifier.verify(
            cand, VerificationContext(task_id=task.task_id, evidence=[input_ev, crash_ev]),
        ))
        assert result.status is VulnerabilityStatus.UNCERTAIN
        assert result.metadata["failure_classification"] == "input_identity_mismatch"

    def test_source_swapped_refused_before_rebuild(self, tmp_path: Path) -> None:
        manager = InMemoryTaskManager()
        task = manager.create_task(Target(
            target_id="target-1", path=str(tmp_path), target_type=TargetType.SOURCE,
        ))
        input_ev, crash_ev, _, _ = _discovery_evidence(tmp_path, task.task_id)
        cand, vuln_src, _, _ = _candidate(tmp_path, task.task_id, input_ev, crash_ev)
        vuln_src.write_text("// swapped source tree", encoding="utf-8")

        verifier = ReplayBackedVerifier(
            base=EvidenceVerifier(),
            replay=ReplayVerifier(
                compile_fn=_Compiles(),
                run_fn=_Runs(RunOutcome(True, False, 1, ASAN_CRASH)),
                work_root=tmp_path / "replay",
            ),
        )
        from vulnagent.contracts import VerificationContext
        result = asyncio.run(verifier.verify(
            cand, VerificationContext(task_id=task.task_id, evidence=[input_ev, crash_ev]),
        ))
        assert result.status is VulnerabilityStatus.UNCERTAIN
        assert result.metadata["failure_classification"] == "source_identity_mismatch"


class TestFixSemantics:
    def test_fixed_normal_exit_confirms(self, tmp_path: Path) -> None:
        manager = InMemoryTaskManager()
        task = manager.create_task(Target(
            target_id="target-1", path=str(tmp_path), target_type=TargetType.SOURCE,
        ))
        input_ev, crash_ev, _, _ = _discovery_evidence(tmp_path, task.task_id)
        legal = tmp_path / "legal.bin"; legal.write_bytes(b"legal regression input")
        cand, _, _, _ = _candidate(tmp_path, task.task_id, input_ev, crash_ev,
                                   legal_inputs=[legal])
        verifier = ReplayBackedVerifier(
            base=EvidenceVerifier(),
            replay=ReplayVerifier(
                compile_fn=_Compiles(),
                run_fn=_Runs(
                    RunOutcome(True, False, 1, ASAN_CRASH),
                    RunOutcome(True, False, 0, "clean"),
                ),
                work_root=tmp_path / "replay",
            ),
        )
        from vulnagent.contracts import VerificationContext
        result = asyncio.run(verifier.verify(
            cand, VerificationContext(task_id=task.task_id, evidence=[input_ev, crash_ev]),
        ))
        assert result.status is VulnerabilityStatus.CONFIRMED
        assert result.metadata["fix_validated"] is True

    def test_fixed_compile_failure_never_confirms(self, tmp_path: Path) -> None:
        manager = InMemoryTaskManager()
        task = manager.create_task(Target(
            target_id="target-1", path=str(tmp_path), target_type=TargetType.SOURCE,
        ))
        input_ev, crash_ev, _, _ = _discovery_evidence(tmp_path, task.task_id)
        cand, _, _, _ = _candidate(tmp_path, task.task_id, input_ev, crash_ev)
        verifier = ReplayBackedVerifier(
            base=EvidenceVerifier(),
            replay=ReplayVerifier(
                compile_fn=_Compiles(fixed_fails=True),
                run_fn=_Runs(RunOutcome(True, False, 1, ASAN_CRASH)),
                work_root=tmp_path / "replay",
            ),
        )
        from vulnagent.contracts import VerificationContext
        result = asyncio.run(verifier.verify(
            cand, VerificationContext(task_id=task.task_id, evidence=[input_ev, crash_ev]),
        ))
        assert result.status is VulnerabilityStatus.UNCERTAIN
        assert result.metadata["fix_validated"] is False

    def test_no_fixed_sources_is_none_not_false(self, tmp_path: Path) -> None:
        manager = InMemoryTaskManager()
        task = manager.create_task(Target(
            target_id="target-1", path=str(tmp_path), target_type=TargetType.SOURCE,
        ))
        input_ev, crash_ev, _, _ = _discovery_evidence(tmp_path, task.task_id)
        cand, _, _, _ = _candidate(tmp_path, task.task_id, input_ev, crash_ev, with_fixed=False)
        verifier = ReplayBackedVerifier(
            base=EvidenceVerifier(),
            replay=ReplayVerifier(
                compile_fn=_Compiles(),
                run_fn=_Runs(RunOutcome(True, False, 1, ASAN_CRASH)),
                work_root=tmp_path / "replay",
            ),
        )
        from vulnagent.contracts import VerificationContext
        result = asyncio.run(verifier.verify(
            cand, VerificationContext(task_id=task.task_id, evidence=[input_ev, crash_ev]),
        ))
        assert result.status is VulnerabilityStatus.UNCERTAIN
        assert result.metadata["fix_validated"] is None


class TestNoFaultVsEnvironmentBlock:
    def test_clean_exit_is_rejected_not_uncertain(self, tmp_path: Path) -> None:
        """A run that completes normally (rc=0, no signature) means the fault
        did NOT reproduce -> REJECTED, distinct from an environment block."""
        manager = InMemoryTaskManager()
        task = manager.create_task(Target(
            target_id="target-1", path=str(tmp_path), target_type=TargetType.SOURCE,
        ))
        input_ev, crash_ev, _, _ = _discovery_evidence(tmp_path, task.task_id)
        cand, _, _, _ = _candidate(tmp_path, task.task_id, input_ev, crash_ev, with_fixed=False)
        verifier = ReplayBackedVerifier(
            base=EvidenceVerifier(),
            replay=ReplayVerifier(
                compile_fn=_Compiles(),
                run_fn=_Runs(RunOutcome(True, False, 0, "clean exit")),
                work_root=tmp_path / "replay",
            ),
        )
        from vulnagent.contracts import VerificationContext
        result = asyncio.run(verifier.verify(
            cand, VerificationContext(task_id=task.task_id, evidence=[input_ev, crash_ev]),
        ))
        assert result.status is VulnerabilityStatus.REJECTED

    def test_vuln_build_failure_is_uncertain_env_block(self, tmp_path: Path) -> None:
        """A failed build is an environment block -> UNCERTAIN, never REJECTED
        and never CONFIRMED."""
        manager = InMemoryTaskManager()
        task = manager.create_task(Target(
            target_id="target-1", path=str(tmp_path), target_type=TargetType.SOURCE,
        ))
        input_ev, crash_ev, _, _ = _discovery_evidence(tmp_path, task.task_id)
        cand, _, _, _ = _candidate(tmp_path, task.task_id, input_ev, crash_ev, with_fixed=False)

        def _bad_compile(sources, output):
            return CompileResult(compiled=False, reason="clang missing")

        verifier = ReplayBackedVerifier(
            base=EvidenceVerifier(),
            replay=ReplayVerifier(
                compile_fn=_bad_compile,  # type: ignore[arg-type]
                run_fn=_Runs(RunOutcome(True, False, 1, ASAN_CRASH)),
                work_root=tmp_path / "replay",
            ),
        )
        from vulnagent.contracts import VerificationContext
        result = asyncio.run(verifier.verify(
            cand, VerificationContext(task_id=task.task_id, evidence=[input_ev, crash_ev]),
        ))
        assert result.status is VulnerabilityStatus.UNCERTAIN
        assert result.metadata["failure_classification"] != "target_fault"


class TestReplayEvidenceReflux:
    def test_generated_replay_evidence_returns_with_agent_result(self, tmp_path: Path) -> None:
        manager = InMemoryTaskManager()
        task = manager.create_task(Target(
            target_id="target-1", path=str(tmp_path), target_type=TargetType.SOURCE,
        ))
        input_ev, crash_ev, _, _ = _discovery_evidence(tmp_path, task.task_id)
        legal = tmp_path / "legal.bin"; legal.write_bytes(b"legal regression input")
        cand, _, _, _ = _candidate(tmp_path, task.task_id, input_ev, crash_ev,
                                   legal_inputs=[legal])
        verifier = VerificationAgent(ReplayBackedVerifier(
            base=EvidenceVerifier(),
            replay=ReplayVerifier(
                compile_fn=_Compiles(),
                run_fn=_Runs(
                    RunOutcome(True, False, 1, ASAN_CRASH),
                    RunOutcome(True, False, 0, "clean"),
                ),
                work_root=tmp_path / "replay",
            ),
        ))
        context = AnalysisContext(task=task, findings=[cand], evidence=[input_ev, crash_ev])
        result = asyncio.run(verifier.run(task, context))

        # The verdict is CONFIRMED; the candidate status was written by Verification.
        assert result.verifications[0].status is VulnerabilityStatus.CONFIRMED
        assert result.findings[0].status is VulnerabilityStatus.CONFIRMED
        # Independent replay-log Evidence was generated and refluxed.
        replay_logs = [e for e in result.evidence if e.source == "independent_replay"]
        assert replay_logs, "independent replay must produce its own Evidence"
        # The replay-generated evidence ids referenced by the verdict all
        # resolve to evidence this agent produced (the discovery-side ids were
        # already in the shared input context).
        returned = {e.evidence_id: e for e in result.evidence}
        generated_ids = {e.evidence_id for e in replay_logs}
        verdict_ids = set(result.verifications[0].evidence_ids)
        assert generated_ids <= verdict_ids, "verdict must reference the generated replay logs"
        for eid in generated_ids:
            assert eid in returned, f"generated replay evidence {eid} not refluxed"
        # The generated log evidence carries its own run identity and artifact.
        for log in replay_logs:
            assert log.data["independent_run_id"]
            assert log.artifact_path and Path(log.artifact_path).is_file()


class TestCandidateAdapterBindsArtifactHash:
    def test_evidence_items_promote_artifact_sha256(self, tmp_path: Path) -> None:
        """The research adapter must surface the stored artifact hash on the
        standard data['artifact_sha256'] key so the verifier can re-check it."""
        artifact = tmp_path / "crash.log"
        artifact.write_text(ASAN_CRASH, encoding="utf-8")
        stored = {
            "kind": "stack", "path": artifact.name,
            "hash": hashlib.sha256(artifact.read_bytes()).hexdigest()[:16],
            "note": "", "stored": False,
        }
        items = [(
            EvidenceType.STACK_TRACE, "stack artifact",
            {"artifact": stored}, artifact.name,
        )]
        out = evidence_items_to_contracts(items, task_id="t-hash")
        assert out[0].data["artifact_sha256"] == stored["hash"]
