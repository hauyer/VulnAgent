"""Internal replay job DTO, registry, factory, and identity validator.

Batch A (guide §4.A): the formal service path must automatically produce an
immutable ReplayJob for every discovery candidate that carries run artifacts,
and the VerificationAgent must validate input/source identity against the
actual replay bytes before allowing any CONFIRMED verdict.

ReplayJob is an INTERNAL DTO -- it is NOT part of vulnagent.contracts.
Frozen public schemas (Task, AgentMessage, VulnerabilityCandidate, Evidence)
are never modified by this module.
"""

from __future__ import annotations

import hashlib
import uuid
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Callable

from vulnagent.contracts import (
    Evidence,
    EvidenceType,
    VerificationResult,
    VulnerabilityStatus,
)
from vulnagent.utils.ids import new_evidence_id

__all__ = [
    "ReplayJob",
    "ReplayJobRegistry",
    "build_replay_job",
    "ReplayJobValidator",
    "JOB_PENDING",
    "JOB_COMPLETE",
    "JOB_INCOMPLETE",
    "JOB_INPUT_MODIFIED",
    "JOB_SOURCE_DRIFTED",
    "JOB_ENV_FAULT",
    "JOB_NOT_REPRODUCED",
    "JOB_REPRODUCED",
]

# -- Job lifecycle statuses -------------------------------------------------
JOB_PENDING = "pending"
JOB_COMPLETE = "complete"
JOB_INCOMPLETE = "incomplete"
JOB_INPUT_MODIFIED = "input_modified"
JOB_SOURCE_DRIFTED = "source_drifted"
JOB_ENV_FAULT = "env_fault"
JOB_NOT_REPRODUCED = "not_reproduced"
JOB_REPRODUCED = "reproduced"


@dataclass(frozen=True, slots=True)
class ReplayJob:
    """Immutable identity record binding a discovery candidate to an
    independent second-execution replay.

    All fields record WHAT was observed during discovery so the verification
    side can re-execute against the SAME input / source / build and detect
    drift.  This DTO is internal to the verification layer and must not be
    added to ``vulnagent.contracts``.
    """

    job_id: str
    discovery_run_id: str
    candidate_id: str
    target_id: str
    source_snapshot_hash: str
    harness_id: str
    build_fingerprint: str
    input_sha256: str
    exec_args: dict[str, Any]
    expected_fault_location: str
    raw_log_ref: str
    pinned_version: str
    status: str = JOB_PENDING

    @classmethod
    def from_experiment_spec(
        cls,
        spec: Any,
        discovery_artifacts: dict[str, Any],
        *,
        candidate_id: str = "",
        target_id: str = "",
    ) -> "ReplayJob":
        """Assemble a ReplayJob from an ExperimentSpec and discovery artifacts.

        The spec provides hypothesis identity and source snapshot id; the
        artifacts provide concrete input bytes, build fingerprint, raw log
        path, and pinned version that the independent replay must reproduce.
        """
        input_bytes = discovery_artifacts.get("input_bytes", b"")
        if not isinstance(input_bytes, bytes):
            input_bytes = b""
        input_sha = (
            hashlib.sha256(input_bytes).hexdigest() if input_bytes else ""
        )
        return cls(
            job_id=f"replay-job-{uuid.uuid4().hex[:12]}",
            discovery_run_id=str(discovery_artifacts.get("discovery_run_id", "")),
            candidate_id=candidate_id
            or str(discovery_artifacts.get("candidate_id", "")),
            target_id=target_id or str(discovery_artifacts.get("target_id", "")),
            source_snapshot_hash=str(
                discovery_artifacts.get("source_snapshot_hash", "")
                or getattr(spec, "source_snapshot_id", "")
            ),
            harness_id=str(discovery_artifacts.get("harness_id", "")),
            build_fingerprint=str(
                discovery_artifacts.get("build_fingerprint", "")
            ),
            input_sha256=input_sha,
            exec_args=dict(discovery_artifacts.get("exec_args", {})),
            expected_fault_location=str(
                discovery_artifacts.get("expected_fault_location", "")
            ),
            raw_log_ref=str(discovery_artifacts.get("raw_log_ref", "")),
            pinned_version=str(discovery_artifacts.get("pinned_version", "")),
        )

    def to_evidence(self, *, task_id: str) -> Evidence:
        """Register this job as a VERIFICATION_RESULT Evidence.

        The Evidence carries the full identity record so a report can walk
        from the verdict back to the discovery run's input / source / build.
        Uses a fresh evidence_id -- never reuses discovery-side IDs.
        """
        return Evidence(
            evidence_id=new_evidence_id(),
            task_id=task_id,
            evidence_type=EvidenceType.VERIFICATION_RESULT,
            source="verification.replay_job",
            description=f"ReplayJob {self.job_id} status={self.status}",
            data={
                "replay_job_id": self.job_id,
                "discovery_run_id": self.discovery_run_id,
                "candidate_id": self.candidate_id,
                "target_id": self.target_id,
                "source_snapshot_hash": self.source_snapshot_hash,
                "harness_id": self.harness_id,
                "build_fingerprint": self.build_fingerprint,
                "input_sha256": self.input_sha256,
                "exec_args": dict(self.exec_args),
                "expected_fault_location": self.expected_fault_location,
                "raw_log_ref": self.raw_log_ref,
                "pinned_version": self.pinned_version,
                "job_status": self.status,
            },
            reliability=0.8,
            created_by="verification.replay_job",
        )


class ReplayJobRegistry:
    """Internal in-memory registry mapping candidate_id -> ReplayJob.

    Not part of frozen contracts.  Discovery side attaches replay identity
    here without modifying VulnerabilityCandidate fields; VerificationAgent
    looks it up by candidate_id.
    """

    def __init__(self) -> None:
        self._jobs: dict[str, ReplayJob] = {}

    def register(self, job: ReplayJob) -> ReplayJob:
        self._jobs[job.candidate_id] = job
        return job

    def get(self, candidate_id: str) -> ReplayJob | None:
        return self._jobs.get(candidate_id)

    def all(self) -> list[ReplayJob]:
        return list(self._jobs.values())

    def clear(self) -> None:
        self._jobs.clear()


def build_replay_job(
    spec: Any,
    discovery_artifacts: dict[str, Any],
    *,
    candidate: Any = None,
) -> ReplayJob:
    """Factory: build a ReplayJob from spec + discovery artifacts.

    If a candidate is provided, its vulnerability_id and target_id are used
    as the binding keys.
    """
    candidate_id = getattr(candidate, "vulnerability_id", "") or ""
    target_id = getattr(candidate, "target_id", "") or ""
    return ReplayJob.from_experiment_spec(
        spec,
        discovery_artifacts,
        candidate_id=candidate_id,
        target_id=target_id,
    )


# Type for pluggable readers (tests inject fakes).
InputReader = Callable[[str], bytes]
SourceHasher = Callable[[str], str]


def _default_read_input(path: str) -> bytes:
    return Path(path).read_bytes()


def _default_source_hash(path: str) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class ReplayJobValidator:
    """Validate a ReplayJob's identity against the actual replay execution.

    Detects six failure classes:
      * incomplete     -- no input hash was recorded at discovery time;
      * input_modified  -- replay input bytes differ from discovery hash;
      * source_drifted -- replay source hash differs from discovery snapshot;
      * env_fault       -- replay execution threw an exception;
      * not_reproduced -- replay ran but the target fault did not recur;
      * reproduced     -- replay independently observed the expected fault.
    """

    def __init__(
        self,
        *,
        input_reader: InputReader | None = None,
        source_hasher: SourceHasher | None = None,
    ) -> None:
        self._read_input = input_reader or _default_read_input
        self._hash_source = source_hasher or _default_source_hash

    def validate(
        self,
        job: ReplayJob,
        *,
        input_path: str = "",
        source_path: str = "",
        replay_result: VerificationResult | None = None,
        replay_exception: Exception | None = None,
    ) -> tuple[ReplayJob, VerificationResult | None]:
        """Validate identity and classify the replay outcome.

        Returns ``(updated_job, adjusted_result)``.  ``adjusted_result`` is
        ``None`` when the underlying verifier's verdict stands; otherwise it
        is a new VerificationResult that overrides the verdict (identity
        failures must never silently become CONFIRMED).
        """
        # 1) incomplete: no input hash recorded
        if not job.input_sha256:
            updated = replace(job, status=JOB_INCOMPLETE)
            return updated, self._override(
                job,
                replay_result,
                VulnerabilityStatus.UNCERTAIN,
                "ReplayJob has no input_sha256; cannot independently re-execute",
            )

        # 2) input_modified: actual replay input differs from discovery hash
        if input_path:
            try:
                actual = self._read_input(input_path)
            except OSError:
                updated = replace(job, status=JOB_ENV_FAULT)
                return updated, self._override(
                    job,
                    replay_result,
                    VulnerabilityStatus.UNCERTAIN,
                    f"Cannot read replay input at {input_path!r}; environment fault",
                )
            actual_hash = hashlib.sha256(actual).hexdigest()
            if actual_hash != job.input_sha256:
                updated = replace(job, status=JOB_INPUT_MODIFIED)
                return updated, self._override(
                    job,
                    replay_result,
                    VulnerabilityStatus.REJECTED,
                    (
                        "Input sha256 mismatch: discovery="
                        f"{job.input_sha256[:16]}... "
                        f"actual={actual_hash[:16]}...; "
                        "input may have been modified between discovery and replay"
                    ),
                )

        # 3) source_drifted: actual source differs from discovery snapshot
        if source_path and job.source_snapshot_hash:
            try:
                actual_hash = self._hash_source(source_path)
            except OSError:
                updated = replace(job, status=JOB_ENV_FAULT)
                return updated, self._override(
                    job,
                    replay_result,
                    VulnerabilityStatus.UNCERTAIN,
                    f"Cannot read replay source at {source_path!r}; environment fault",
                )
            if actual_hash != job.source_snapshot_hash:
                updated = replace(job, status=JOB_SOURCE_DRIFTED)
                return updated, self._override(
                    job,
                    replay_result,
                    VulnerabilityStatus.UNCERTAIN,
                    (
                        "Source snapshot hash drift: discovery="
                        f"{job.source_snapshot_hash[:16]}... "
                        f"actual={actual_hash[:16]}...; "
                        "source may have changed between discovery and replay"
                    ),
                )

        # 4) env_fault: replay execution raised
        if replay_exception is not None:
            updated = replace(job, status=JOB_ENV_FAULT)
            return updated, self._override(
                job,
                replay_result,
                VulnerabilityStatus.UNCERTAIN,
                f"Replay execution environment failure: {replay_exception!s}",
            )

        # 5) No underlying verdict -> incomplete
        if replay_result is None:
            updated = replace(job, status=JOB_INCOMPLETE)
            return updated, None

        # 6) Classify based on the underlying verifier's verdict
        if replay_result.status == VulnerabilityStatus.CONFIRMED:
            updated = replace(job, status=JOB_REPRODUCED)
            return updated, replay_result
        if replay_result.status == VulnerabilityStatus.REJECTED:
            updated = replace(job, status=JOB_NOT_REPRODUCED)
            return updated, replay_result

        # UNCERTAIN from underlying verifier -> environment/harness fault
        updated = replace(job, status=JOB_ENV_FAULT)
        return updated, replay_result

    @staticmethod
    def _override(
        job: ReplayJob,
        original: VerificationResult | None,
        status: VulnerabilityStatus,
        rationale: str,
    ) -> VerificationResult:
        """Build an override verdict that never reuses discovery evidence IDs."""
        base_task_id = original.task_id if original else ""
        return VerificationResult(
            vulnerability_id=job.candidate_id,
            task_id=base_task_id,
            status=status,
            confidence=0.3,
            rationale=rationale,
            evidence_ids=[],
            metadata={
                "replay_job_override": True,
                "replay_job_id": job.job_id,
            },
        )
