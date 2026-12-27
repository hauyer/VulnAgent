"""Compatibility names for the retired automation-side crash verifier.

Formal candidates are verified by ``verification.ProjectReplayVerifier``.
An old ``CrashRecord`` contains no authorization/source/build identity, so
this facade records a deferred result without executing a target, suggesting
or applying a patch, or issuing a second independent verdict.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Sequence

from vulnagent.automation.episode_runner import ContainerRunner, CrashRecord
from vulnagent.automation.harness_gen import OllamaClient
from vulnagent.contracts import Evidence, VerificationResult
from vulnagent.verification.project_replay import deferred_legacy_result, deferred_legacy_verdict
from vulnagent.verification.replay_job import ReplayJob, new_replay_job_id

__all__ = ["CrashVerification", "VerificationReport", "CrashVerifier", "decide_verdict"]


def decide_verdict(vuln_reproduced: bool, fixed_crashed: bool):
    """Forward the legacy call to the verification layer's conservative rule."""
    return deferred_legacy_verdict(vuln_reproduced, fixed_crashed)


@dataclass(frozen=True, slots=True)
class CrashVerification:
    """Legacy report shape; a deferred job is explicitly non-executable."""

    input_name: str
    replay_job: ReplayJob
    fault: str
    root_cause_key: str
    fix_suggestion: str
    fix_generator: str
    vuln_reproduced: bool
    fixed_crashed: bool
    verification: VerificationResult


@dataclass(frozen=True, slots=True)
class VerificationReport:
    task_id: str
    results: tuple[CrashVerification, ...]
    evidence: tuple[Evidence, ...] = field(default_factory=tuple)

    @property
    def confirmed(self) -> int:
        return sum(r.verification.status.value == "confirmed" for r in self.results)

    @property
    def rejected(self) -> int:
        return sum(r.verification.status.value == "rejected" for r in self.results)

    @property
    def uncertain(self) -> int:
        return sum(r.verification.status.value == "uncertain" for r in self.results)


class CrashVerifier:
    """Preserve the old sync API while requiring a formal replay hand-off."""

    def __init__(
        self,
        runner: ContainerRunner,
        binary_name: str,
        *,
        task_id: str = "auto-task",
        target_id: str = "auto-target",
        discovery_run_id: str = "auto-discovery",
        client: OllamaClient | None = None,
        model: str = "",
    ) -> None:
        self.runner = runner
        self.binary_name = binary_name
        self.task_id = task_id
        self.target_id = target_id
        self.discovery_run_id = discovery_run_id
        # Retained as compatibility attributes; legacy verify never calls them.
        self.client = client
        self._forced_model = model

    def verify(self, crashes: Sequence[CrashRecord]) -> VerificationReport:
        """Defer identity-free records to the formal candidate-based verifier."""
        results = []
        for record in crashes:
            identity = hashlib.sha256(
                f"{self.task_id}|{record.root_cause_key}|{record.input_name}".encode()
            ).hexdigest()[:12]
            vulnerability_id = f"auto-{identity}"
            # Kept only for consumers that serialize the legacy report shape.
            # Empty source/hash/build fields make this job non-executable;
            # the path is an unverified hint, never a recorded input identity.
            job = ReplayJob(
                replay_job_id=new_replay_job_id(), discovery_run_id=self.discovery_run_id,
                task_id=self.task_id, vulnerability_id=vulnerability_id,
                target_id=self.target_id, vuln_sources=[], vuln_sources_sha256={},
                fixed_sources=[], fixed_commit="", input_path=f"/workspace/crashes/{record.input_name}",
                input_sha256="", build_flags="", expected_signature=record.fault_kind,
                discovery_log_path=f"/workspace/rounds/round_{record.round_index}.log",
            )
            result = deferred_legacy_result(
                vulnerability_id=vulnerability_id, task_id=self.task_id,
                fault_kind=record.fault_kind, root_cause_key=record.root_cause_key,
            )
            results.append(CrashVerification(
                input_name=record.input_name, replay_job=job, fault=record.fault_kind,
                root_cause_key=record.root_cause_key, fix_suggestion="", fix_generator="deferred",
                vuln_reproduced=False, fixed_crashed=False, verification=result,
            ))
        return VerificationReport(task_id=self.task_id, results=tuple(results))
