"""Stage 4: independent crash verification (the ONLY side allowed to settle).

For every crash from :mod:`vulnagent.automation.episode_runner` this stage
re-runs the *same input bytes* against:

* the vulnerable fuzz binary, and
* the fixed binary built from :mod:`vulnagent.automation.harness_gen`'s
  ``build_fixed.sh`` scaffold (patch suggestion comes from the local ollama
  reading the ASan stack -- a generic bounds-guard template is the fallback).

Each settled verdict carries the required four-tuple

    fault / root_cause / fix / course_judge

and is emitted as a frozen-contract
:class:`~vulnagent.contracts.verification.VerificationResult`. Per project
rules 7 and 9, this module is the exclusive writer of ``CONFIRMED`` /
``REJECTED``; discovery layers only ever hand it crashes. The decision function
:func:`decide_verdict` is pure so the verdict matrix is unit-tested without
docker.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Sequence

from vulnagent.automation.episode_runner import ContainerRunner, CrashRecord, ExecResult
from vulnagent.automation.harness_gen import OllamaClient
from vulnagent.contracts import Evidence, EvidenceType, VerificationResult, VulnerabilityStatus
from vulnagent.verification.replay_job import ReplayJob, new_replay_job_id

__all__ = ["CrashVerification", "VerificationReport", "CrashVerifier", "decide_verdict"]

logger = logging.getLogger(__name__)

_ASAN_RE = re.compile(r"ERROR:\s*(AddressSanitizer|UndefinedBehaviorSanitizer)")
_SHA_RE = re.compile(r"^([0-9a-f]{16,})")

_ENV_EXPORT = (
    "export ASAN_SYMBOLIZER_PATH=/usr/bin/llvm-symbolizer-18; "
    "export LLVM_SYMBOLIZER_PATH=/usr/bin/llvm-symbolizer-18; "
    "export ASAN_OPTIONS=symbolize=1:detect_leaks=0; "
    "export UBSAN_OPTIONS=halt_on_error=0:print_stacktrace=0; "
)


def decide_verdict(vuln_reproduced: bool, fixed_crashed: bool) -> tuple[VulnerabilityStatus, str]:
    """Pure same-input contrast decision.

    * vuln build does not reproduce            -> ``REJECTED`` (harness/env flake);
    * vuln reproduces AND fixed build is clean  -> ``CONFIRMED``;
    * vuln reproduces AND fixed still crashes  -> ``UNCERTAIN`` (patch
      insufficient, or a second root cause -- triage, never auto-confirmed).
    """
    if not vuln_reproduced:
        return (
            VulnerabilityStatus.REJECTED,
            "vulnerable build does not fault on the recorded input bytes: "
            "discovery crash was a harness/environment flake, not a stable defect",
        )
    if not fixed_crashed:
        return (
            VulnerabilityStatus.CONFIRMED,
            "same input faults on the vulnerable build and is cleared by the "
            "bounds-hardening patch: independent vuln-vs-fixed contrast holds",
        )
    return (
        VulnerabilityStatus.UNCERTAIN,
        "vulnerable build reproduces, but the fixed build still faults on the "
        "same input: patch insufficient or a second root cause; manual triage "
        "required before any CONFIRMED claim",
    )


def _template_fix_suggestion(root_cause_key: str) -> str:
    return (
        f"Template fix for [{root_cause_key}]: add an explicit input-length "
        "guard at the entry boundary (`if (size < REQUIRED) return;`) before the "
        "out-of-bounds access, plus an internal bounds check on the offending "
        "index. No behavior change for well-formed inputs."
    )


@dataclass(frozen=True, slots=True)
class CrashVerification:
    """One settled crash: four-tuple + contract verdict + replay identity."""

    input_name: str
    replay_job: ReplayJob
    fault: str
    root_cause_key: str
    fix_suggestion: str
    fix_generator: str  # "ollama:<model>" | "template"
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
        return sum(1 for r in self.results if r.verification.status == VulnerabilityStatus.CONFIRMED)

    @property
    def rejected(self) -> int:
        return sum(1 for r in self.results if r.verification.status == VulnerabilityStatus.REJECTED)

    @property
    def uncertain(self) -> int:
        return sum(1 for r in self.results if r.verification.status == VulnerabilityStatus.UNCERTAIN)


class CrashVerifier:
    """Independent replay-and-settle boundary. Runs inside the container."""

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
        self.client = client
        self._forced_model = model

    def _replay(self, binary: str, crash: str) -> ExecResult:
        inner = (
            f"{_ENV_EXPORT}"
            f"/workspace/build/{binary} /workspace/crashes/{crash} -runs=1 "
            f"2>&1 | tail -40"
        )
        return self.runner.run_shell(inner, timeout_s=180)

    def _input_hash(self, crash: str) -> str:
        res = self.runner.run_shell(f"sha256sum /workspace/crashes/{crash}", timeout_s=30)
        m = _SHA_RE.search(res.stdout.strip())
        return m.group(1)[:16] if m else ""

    def _fix_suggestion(self, stack: str) -> tuple[str, str]:
        if self.client is not None:
            ok, info = self.client.is_available()
            if ok:
                model = self._forced_model or info
                try:
                    out = self.client.generate(
                        "The ASan stack trace below describes a memory-safety "
                        "crash. Reply with ONLY a short C-style bounds-check fix "
                        "description (one paragraph), no prose preamble.\n"
                        f"Stack:\n{stack[-2000:]}",
                        model,
                    )
                    if out.strip():
                        return out.strip(), f"ollama:{model}"
                except (ValueError, OSError) as exc:
                    logger.warning("ollama fix suggestion failed: %s", exc)
        return _template_fix_suggestion(""), "template"

    def verify(self, crashes: Sequence[CrashRecord]) -> VerificationReport:
        results: list[CrashVerification] = []
        evidence: list[Evidence] = []
        for rec in crashes:
            vuln = self._replay(f"{self.binary_name}", rec.input_name)
            fixed = self._replay(f"{self.binary_name}_fixed", rec.input_name)
            vuln_fault = bool(_ASAN_RE.search(vuln.stdout))
            fixed_fault = bool(_ASAN_RE.search(fixed.stdout))

            fix_text, fix_gen = self._fix_suggestion(vuln.stdout)
            status, rationale = decide_verdict(vuln_fault, fixed_fault)

            job = ReplayJob(
                replay_job_id=new_replay_job_id(),
                discovery_run_id=self.discovery_run_id,
                task_id=self.task_id,
                vulnerability_id=f"auto-{abs(hash(rec.root_cause_key)) % 10**12:012d}",
                target_id=self.target_id,
                vuln_sources=["/workspace/src"],
                vuln_sources_sha256={},
                fixed_sources=["/workspace/src/buildtree-fixed"],
                fixed_commit="autogen-bounds-hardening",
                input_path=f"/workspace/crashes/{rec.input_name}",
                input_sha256=self._input_hash(rec.input_name),
                build_flags="-fsanitize=fuzzer,address,undefined -O1",
                expected_signature=rec.root_cause_key,
                expected_location="",
                discovery_log_path=f"/workspace/rounds/round_{rec.round_index}.log",
            )

            vid = job.vulnerability_id
            confidence = {
                VulnerabilityStatus.CONFIRMED: 0.9,
                VulnerabilityStatus.REJECTED: 0.8,
                VulnerabilityStatus.UNCERTAIN: 0.5,
            }[status]
            verdict = VerificationResult(
                vulnerability_id=vid,
                task_id=self.task_id,
                status=status,
                confidence=confidence,
                rationale=(
                    f"fault={rec.fault_kind} | root_cause={rec.root_cause_key} | "
                    f"fix={fix_text} | course_judge={rationale}"
                ),
                evidence_ids=[f"{vid}-vuln-replay", f"{vid}-fixed-replay"],
                metadata={
                    "replay_job_id": job.replay_job_id,
                    "input_sha256": job.input_sha256,
                    "fix_generator": fix_gen,
                    "vuln_exit_fault": vuln_fault,
                    "fixed_exit_fault": fixed_fault,
                },
            )
            results.append(CrashVerification(
                input_name=rec.input_name,
                replay_job=job,
                fault=rec.fault_kind,
                root_cause_key=rec.root_cause_key,
                fix_suggestion=fix_text,
                fix_generator=fix_gen,
                vuln_reproduced=vuln_fault,
                fixed_crashed=fixed_fault,
                verification=verdict,
            ))
            evidence.append(Evidence(
                evidence_id=f"{vid}-vuln-replay", task_id=self.task_id,
                evidence_type=EvidenceType.CRASH_LOG, source="crash_verify",
                description=f"vuln replay stderr for {rec.input_name}",
                reliability=0.9 if vuln_fault else 0.6, created_by="crash_verify",
            ))
            evidence.append(Evidence(
                evidence_id=f"{vid}-fixed-replay", task_id=self.task_id,
                evidence_type=EvidenceType.VERIFICATION_RESULT, source="crash_verify",
                description=f"fixed replay for {rec.input_name}: {'fault' if fixed_fault else 'clean'}",
                reliability=0.8, created_by="crash_verify",
            ))
        return VerificationReport(task_id=self.task_id, results=tuple(results), evidence=tuple(evidence))
