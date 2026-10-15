"""Batch A §4.A tests: auto-generated ReplayJob and identity-validated replay.

These tests use fake ExperimentSpec + discovery artifacts and a mock
verifier -- no real container, no real OSS target, no real compile/run.
They pin the six failure-class semantics:

  * incomplete      -- no input_sha256 recorded;
  * input_modified  -- replay input bytes != discovery hash;
  * source_drifted  -- replay source hash != discovery snapshot;
  * env_fault       -- replay execution raised;
  * not_reproduced  -- underlying verifier returned REJECTED;
  * reproduced      -- underlying verifier returned CONFIRMED.
"""

from __future__ import annotations

import asyncio
import hashlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from vulnagent.contracts import (
    AnalysisContext,
    AgentResult,
    Target,
    TargetType,
    Task,
    TaskStatus,
    VerificationResult,
    VulnerabilityCandidate,
    VulnerabilityLocation,
    VulnerabilityStatus,
)
from vulnagent.agents.verification_agent import VerificationAgent
from vulnagent.verification.replay_job import (
    JOB_ENV_FAULT,
    JOB_INCOMPLETE,
    JOB_INPUT_MODIFIED,
    JOB_NOT_REPRODUCED,
    JOB_REPRODUCED,
    JOB_SOURCE_DRIFTED,
    ReplayJob,
    ReplayJobRegistry,
    ReplayJobValidator,
    build_replay_job,
)


# -- helpers ----------------------------------------------------------------

def _fake_spec() -> SimpleNamespace:
    """Minimal stand-in for ExperimentSpec (avoids importing research)."""
    return SimpleNamespace(
        hypothesis_id="hyp-1",
        target_callsite_id="cs-1",
        source_snapshot_id="src-snap-v1",
    )


def _artifacts(input_bytes: bytes = b"trigger-data-1234") -> dict:
    return {
        "discovery_run_id": "run-discovery-001",
        "candidate_id": "cand-001",
        "target_id": "target-demo",
        "input_bytes": input_bytes,
        "build_fingerprint": "clang-asan-abc123",
        "source_snapshot_hash": hashlib.sha256(b"v1-source").hexdigest(),
        "harness_id": "harness-demo",
        "exec_args": {
            "timeout_seconds": 30,
            "memory_limit_mb": 1024,
            "vuln_sources": ["vuln.c"],
            "fixed_sources": [],
            "input_path": "",
            "expected_signature": "heap-buffer-overflow",
        },
        "expected_fault_location": "vuln.c:42",
        "raw_log_ref": "artifacts/discovery/run-001/crash.log",
        "pinned_version": "v1.0.0",
    }


def _candidate(cand_id: str = "cand-001") -> VulnerabilityCandidate:
    return VulnerabilityCandidate(
        vulnerability_id=cand_id,
        task_id="task-1",
        title="possible overflow",
        vulnerability_type="CWE-120",
        cwe_id="CWE-120",
        description="hypothesis",
        target_id="target-demo",
        location=VulnerabilityLocation(
            file_path="vuln.c", function_name="process"
        ),
        source_agent="research",
        source_type="research",
        confidence=0.5,
        status=VulnerabilityStatus.CANDIDATE,
        evidence_ids=[],
    )


class _FakeVerifier:
    """Mock VulnerabilityVerifier returning a pre-set result."""

    def __init__(self, result: VerificationResult) -> None:
        self._result = result
        self.calls: list[VulnerabilityCandidate] = []

    async def verify(
        self,
        candidate: VulnerabilityCandidate,
        context: object,
    ) -> VerificationResult:
        self.calls.append(candidate)
        return self._result


def _conf_result(cand_id: str = "cand-001") -> VerificationResult:
    return VerificationResult(
        vulnerability_id=cand_id,
        task_id="task-1",
        status=VulnerabilityStatus.CONFIRMED,
        confidence=0.9,
        rationale="reproduced",
        evidence_ids=["ev-discovery-1"],
    )


def _reject_result(cand_id: str = "cand-001") -> VerificationResult:
    return VerificationResult(
        vulnerability_id=cand_id,
        task_id="task-1",
        status=VulnerabilityStatus.REJECTED,
        confidence=0.5,
        rationale="not reproduced",
        evidence_ids=["ev-discovery-1"],
    )


def _uncertain_result(cand_id: str = "cand-001") -> VerificationResult:
    return VerificationResult(
        vulnerability_id=cand_id,
        task_id="task-1",
        status=VulnerabilityStatus.UNCERTAIN,
        confidence=0.5,
        rationale="env issue",
        evidence_ids=["ev-discovery-1"],
    )


def _make_task() -> Task:
    return Task(
        task_id="task-1",
        target=Target(
            target_id="target-demo",
            path="/tmp/demo",
            target_type=TargetType.SOURCE,
        ),
        status=TaskStatus.ANALYZING,
    )


def _make_context(candidate: VulnerabilityCandidate) -> AnalysisContext:
    return AnalysisContext(
        task=_make_task(),
        findings=[candidate],
        evidence=[],
    )


# -- Test 1: ReplayJob auto-generated with all fields -----------------------

class TestReplayJobFactory:
    def test_fields_complete(self) -> None:
        spec = _fake_spec()
        artifacts = _artifacts()
        job = build_replay_job(spec, artifacts, candidate=_candidate())

        assert job.job_id.startswith("replay-job-")
        assert job.discovery_run_id == "run-discovery-001"
        assert job.candidate_id == "cand-001"
        assert job.target_id == "target-demo"
        assert job.source_snapshot_hash == hashlib.sha256(b"v1-source").hexdigest()
        assert job.harness_id == "harness-demo"
        assert job.build_fingerprint == "clang-asan-abc123"
        assert job.input_sha256 == hashlib.sha256(b"trigger-data-1234").hexdigest()
        assert job.exec_args["timeout_seconds"] == 30
        assert job.expected_fault_location == "vuln.c:42"
        assert job.raw_log_ref == "artifacts/discovery/run-001/crash.log"
        assert job.pinned_version == "v1.0.0"
        assert job.status == "pending"

    def test_no_input_bytes_gives_empty_sha(self) -> None:
        spec = _fake_spec()
        artifacts = _artifacts(input_bytes=b"")
        job = build_replay_job(spec, artifacts)
        assert job.input_sha256 == ""

    def test_to_evidence_creates_fresh_id(self) -> None:
        spec = _fake_spec()
        artifacts = _artifacts()
        job = build_replay_job(spec, artifacts, candidate=_candidate())
        ev = job.to_evidence(task_id="task-1")
        assert ev.evidence_id.startswith("evidence-")
        assert ev.task_id == "task-1"
        assert ev.data["replay_job_id"] == job.job_id
        assert ev.data["job_status"] == "pending"
        # Must not reuse discovery evidence ids.
        assert ev.data["candidate_id"] == "cand-001"


# -- Test 2: VerificationAgent looks up ReplayJob via internal registry ----

class TestVerificationAgentReplayIntegration:
    def test_agent_fetches_job_from_registry(self) -> None:
        spec = _fake_spec()
        artifacts = _artifacts()
        job = build_replay_job(spec, artifacts, candidate=_candidate())
        registry = ReplayJobRegistry()
        registry.register(job)

        verifier = _FakeVerifier(_conf_result())
        agent = VerificationAgent(
            verifier,
            replay_registry=registry,
            replay_validator=ReplayJobValidator(),
        )
        result = asyncio.run(
            agent.run(_make_task(), _make_context(_candidate()))
        )
        assert isinstance(result, AgentResult)
        # The registry should now hold the validated job (status updated).
        stored = registry.get("cand-001")
        assert stored is not None
        assert stored.status == JOB_REPRODUCED
        # The verifier was called with a replay_context injected from the job.
        called = verifier.calls[0]
        assert called.metadata.get("replay_context", {}).get("fixed_commit") == "v1.0.0"

    def test_no_registry_no_breakage(self) -> None:
        """Without registry/validator the agent behaves exactly as before."""
        verifier = _FakeVerifier(_conf_result())
        agent = VerificationAgent(verifier)
        result = asyncio.run(
            agent.run(_make_task(), _make_context(_candidate()))
        )
        assert result.verifications[0].status == VulnerabilityStatus.CONFIRMED


# -- Tests 3-7: six failure paths via ReplayJobValidator --------------------

class TestReplayJobValidator:
    def _make_job(self, input_bytes: bytes = b"trigger-data") -> ReplayJob:
        artifacts = _artifacts(input_bytes=input_bytes)
        return build_replay_job(_fake_spec(), artifacts)

    def test_missing_input_is_incomplete(self) -> None:
        """Empty input_sha256 -> status=incomplete, verdict=UNCERTAIN."""
        artifacts = _artifacts(input_bytes=b"")
        job = build_replay_job(_fake_spec(), artifacts)
        validator = ReplayJobValidator()
        updated, adjusted = validator.validate(
            job, replay_result=_conf_result(),
        )
        assert updated.status == JOB_INCOMPLETE
        assert adjusted is not None
        assert adjusted.status == VulnerabilityStatus.UNCERTAIN
        assert "input_sha256" in adjusted.rationale

    def test_input_modified_is_rejected(self, tmp_path: Path) -> None:
        """Replay input bytes differ from discovery hash -> input_modified."""
        original = b"trigger-data-1234"
        artifacts = _artifacts(input_bytes=original)
        job = build_replay_job(_fake_spec(), artifacts)

        # Write a DIFFERENT input file for replay.
        replay_input = tmp_path / "replay.bin"
        replay_input.write_bytes(b"tampered-data-XXXX")

        validator = ReplayJobValidator()
        updated, adjusted = validator.validate(
            job,
            input_path=str(replay_input),
            replay_result=_conf_result(),
        )
        assert updated.status == JOB_INPUT_MODIFIED
        assert adjusted is not None
        assert adjusted.status == VulnerabilityStatus.REJECTED
        assert "mismatch" in adjusted.rationale

    def test_source_drifted_is_uncertain(self, tmp_path: Path) -> None:
        """Replay source hash != discovery snapshot -> source_drifted."""
        artifacts = _artifacts()
        artifacts["source_snapshot_hash"] = hashlib.sha256(b"v1-source").hexdigest()
        job = build_replay_job(_fake_spec(), artifacts)

        # Write a DIFFERENT source file.
        replay_source = tmp_path / "vuln.c"
        replay_source.write_bytes(b"v2-source-changed")

        validator = ReplayJobValidator()
        updated, adjusted = validator.validate(
            job,
            source_path=str(replay_source),
            replay_result=_conf_result(),
        )
        assert updated.status == JOB_SOURCE_DRIFTED
        assert adjusted is not None
        assert adjusted.status == VulnerabilityStatus.UNCERTAIN
        assert "drift" in adjusted.rationale

    def test_env_fault_is_uncertain(self) -> None:
        """Replay raised an exception -> env_fault, verdict=UNCERTAIN."""
        job = self._make_job()
        validator = ReplayJobValidator()
        exc = RuntimeError("clang not found")
        updated, adjusted = validator.validate(
            job,
            replay_result=_conf_result(),
            replay_exception=exc,
        )
        assert updated.status == JOB_ENV_FAULT
        assert adjusted is not None
        assert adjusted.status == VulnerabilityStatus.UNCERTAIN
        assert "environment failure" in adjusted.rationale

    def test_not_reproduced_status(self) -> None:
        """Underlying verifier REJECTED -> not_reproduced, verdict stays REJECTED."""
        job = self._make_job()
        validator = ReplayJobValidator()
        updated, adjusted = validator.validate(
            job, replay_result=_reject_result(),
        )
        assert updated.status == JOB_NOT_REPRODUCED
        assert adjusted is not None
        assert adjusted.status == VulnerabilityStatus.REJECTED

    def test_reproduced_status(self) -> None:
        """Underlying verifier CONFIRMED -> reproduced, verdict stays CONFIRMED."""
        job = self._make_job()
        validator = ReplayJobValidator()
        updated, adjusted = validator.validate(
            job, replay_result=_conf_result(),
        )
        assert updated.status == JOB_REPRODUCED
        assert adjusted is not None
        assert adjusted.status == VulnerabilityStatus.CONFIRMED

    def test_uncertain_underlying_becomes_env_fault(self) -> None:
        """Underlying UNCERTAIN -> classified as env_fault."""
        job = self._make_job()
        validator = ReplayJobValidator()
        updated, adjusted = validator.validate(
            job, replay_result=_uncertain_result(),
        )
        assert updated.status == JOB_ENV_FAULT
        assert adjusted is not None


# -- Integration: full agent run with each failure path ---------------------

class TestAgentFailurePaths:
    def _run_agent(
        self,
        artifacts: dict,
        verifier_result: VerificationResult,
        *,
        replay_input_path: str = "",
        replay_source_path: str = "",
        replay_exception: Exception | None = None,
    ) -> tuple[AgentResult, ReplayJobRegistry]:
        job = build_replay_job(_fake_spec(), artifacts)
        registry = ReplayJobRegistry()
        registry.register(job)
        validator = ReplayJobValidator()

        # Patch validator to inject exception if requested.
        orig_validate = validator.validate

        def patched(j, **kw):
            kw["replay_exception"] = replay_exception
            return orig_validate(j, **kw)

        validator.validate = patched  # type: ignore[method-assign]

        verifier = _FakeVerifier(verifier_result)
        agent = VerificationAgent(
            verifier,
            replay_registry=registry,
            replay_validator=validator,
        )
        # Override exec_args paths.
        job2 = build_replay_job(_fake_spec(), artifacts)
        registry._jobs[job2.candidate_id] = job2

        result = asyncio.run(
            agent.run(_make_task(), _make_context(_candidate()))
        )
        return result, registry

    def test_agent_incomplete_no_confirm(self) -> None:
        artifacts = _artifacts(input_bytes=b"")
        result, registry = self._run_agent(artifacts, _conf_result())
        stored = registry.get("cand-001")
        assert stored is not None
        assert stored.status == JOB_INCOMPLETE
        # Verdict must NOT be CONFIRMED.
        assert result.verifications[0].status != VulnerabilityStatus.CONFIRMED

    def test_agent_env_fault_no_confirm(self) -> None:
        artifacts = _artifacts()
        result, registry = self._run_agent(
            artifacts, _conf_result(),
            replay_exception=RuntimeError("build failed"),
        )
        stored = registry.get("cand-001")
        assert stored is not None
        assert stored.status == JOB_ENV_FAULT
        assert result.verifications[0].status != VulnerabilityStatus.CONFIRMED

    def test_agent_not_reproduced(self, tmp_path: Path) -> None:
        artifacts = _artifacts()
        result, registry = self._run_agent(artifacts, _reject_result())
        stored = registry.get("cand-001")
        assert stored is not None
        assert stored.status == JOB_NOT_REPRODUCED
        assert result.verifications[0].status == VulnerabilityStatus.REJECTED

    def test_agent_reproduced_confirms(self, tmp_path: Path) -> None:
        artifacts = _artifacts()
        result, registry = self._run_agent(artifacts, _conf_result())
        stored = registry.get("cand-001")
        assert stored is not None
        assert stored.status == JOB_REPRODUCED
        assert result.verifications[0].status == VulnerabilityStatus.CONFIRMED

    def test_agent_registers_replay_evidence(self) -> None:
        artifacts = _artifacts()
        result, registry = self._run_agent(artifacts, _conf_result())
        # At least one evidence item comes from the replay job.
        replay_evs = [
            e for e in result.evidence
            if e.source == "verification.replay_job"
        ]
        assert len(replay_evs) >= 1
        assert replay_evs[0].data["replay_job_id"] == registry.get("cand-001").job_id
