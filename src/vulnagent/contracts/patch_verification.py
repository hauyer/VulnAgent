"""PUBLIC CONTRACT: patch verification port.

The Discover → Patch → Differential-regress loop used to live only inside
``experiments/run_patch_loop.py``, which ``AGENTS.md`` §4 forbids: a production
capability must not be reachable only from an experiment script. This module
defines the provider-neutral seam so the loop can be injected into
``ApplicationServices`` like every other capability.

Two hard rules are encoded here rather than in the adapter:

* The port is **opt-in**. Nothing calls it unless the Task carries
  ``metadata["enable_patch_verification"] is True``; entering research mode is
  never sufficient.
* The outcome is **descriptive**. ``simulated=True`` outcomes can never claim
  ``verified``; a failed round keeps ``fix_validated=False`` and must not touch
  the confirmed vulnerability's status.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from hashlib import sha256
from typing import Any, Protocol, runtime_checkable

__all__ = [
    "PATCH_VERIFICATION_ENABLE_KEY",
    "PatchVerificationOutcome",
    "PatchVerificationPort",
    "PatchVerificationRequest",
]

#: Task metadata key that opts a run into the container patch loop.
PATCH_VERIFICATION_ENABLE_KEY = "enable_patch_verification"
PATCH_CERTIFICATE_SCHEMA = "patch-certificate/1"


@dataclass(frozen=True, slots=True)
class PatchVerificationRequest:
    """Everything one round needs, all of it already on disk.

    The port never downloads, builds or pulls: ``image`` must already exist and
    ``poc``/``corpus``/``crash_log`` must already be local. Callers that cannot
    satisfy that must not opt in.
    """

    candidate_id: str
    project: str
    image: str
    fuzzer: str
    poc_path: str
    corpus_dir: str
    crash_log: str
    crash_frame: str
    root_cause: str
    patch_text: str
    out_dir: str
    max_rounds: int = 1
    source_context: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "candidate_id": self.candidate_id,
            "project": self.project,
            "image": self.image,
            "fuzzer": self.fuzzer,
            "poc_path": self.poc_path,
            "corpus_dir": self.corpus_dir,
            "crash_log": self.crash_log,
            "crash_frame": self.crash_frame,
            "root_cause": self.root_cause,
            "patch_sha256_input": sha256(self.patch_text.encode("utf-8")).hexdigest() if self.patch_text else "",
            "patch_text_length": len(self.patch_text),
            "out_dir": self.out_dir,
            "max_rounds": self.max_rounds,
        }


@dataclass(frozen=True, slots=True)
class PatchVerificationOutcome:
    """One patch round, projected onto the ``patch-certificate/1`` fields."""

    candidate_id: str
    simulated: bool = False
    applied: bool = False
    verified: bool = False
    fix_validated: bool = False
    patch_sha256: str = ""
    poc_sha256: str = ""
    vuln_build_sha256: str = ""
    patched_build_sha256: str = ""
    build_identity_changed: bool = False
    poc_exit_code_before: int | None = None
    poc_exit_code_after: int | None = None
    ft_baseline: float | None = None
    ft_fixed: float | None = None
    leak_check_status: str = "not_run"
    semantic_audit: dict[str, Any] = field(default_factory=dict)
    notes: str = ""
    logs: dict[str, str] = field(default_factory=dict)
    diff_preview: str = ""
    certificate_path: str = ""
    reasons: list[str] = field(default_factory=list)
    compile_rc_ok: bool | None = None
    baseline_confirmed: bool | None = None
    regression_exit_code: int | None = None
    replay_clean: bool | None = None
    regression_gates: dict[str, bool | None] = field(default_factory=dict)
    behavior_regression: dict[str, Any] = field(default_factory=dict)
    stress: dict[str, Any] = field(default_factory=dict)
    strict_verified: bool = False
    rounds_attempted: int = 0
    round_summaries: list[dict[str, Any]] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        """Read-only projection; field names mirror ``patch-certificate/1``."""
        payload = {
            "schema": PATCH_CERTIFICATE_SCHEMA,
            "candidate_id": self.candidate_id,
            "simulated": self.simulated,
            "applied": self.applied,
            "verified": self.verified,
            "strict_verified": bool(self.strict_verified),
            "fix_validated": self.fix_validated,
            "patch_sha256": self.patch_sha256,
            "poc_sha256": self.poc_sha256,
            "vuln_build_sha256": self.vuln_build_sha256,
            "patched_build_sha256": self.patched_build_sha256,
            "build_identity_changed": self.build_identity_changed,
            "poc_exit_code_before": self.poc_exit_code_before,
            "poc_exit_code_after": self.poc_exit_code_after,
            "ft_baseline": self.ft_baseline,
            "ft_fixed": self.ft_fixed,
            "leak_check_status": self.leak_check_status,
            "semantic_audit": dict(self.semantic_audit),
            "notes": self.notes,
            "logs": dict(self.logs),
            "diff_preview": self.diff_preview,
            "certificate_path": self.certificate_path,
            "reasons": list(self.reasons),
            "compile_rc_ok": self.compile_rc_ok,
            "baseline_confirmed": self.baseline_confirmed,
            "regression_exit_code": self.regression_exit_code,
            "replay_clean": self.replay_clean,
            "regression_gates": dict(self.regression_gates),
            "behavior_regression": dict(self.behavior_regression),
            "rounds_attempted": int(self.rounds_attempted),
            "round_summaries": [dict(item) for item in self.round_summaries],
        }
        if self.stress:
            payload["stress"] = dict(self.stress)
        return payload


@runtime_checkable
class PatchVerificationPort(Protocol):
    """Provider-neutral patch verification capability.

    Implementations must be safe to call with a simulated/stub backend; they
    must never raise for an unavailable container, and must report the real
    reason in ``reasons`` instead of claiming success.
    """

    async def verify_and_patch(
        self,
        request: PatchVerificationRequest,
        *,
        context: Any = None,
        llm: Any = None,
    ) -> PatchVerificationOutcome:
        ...
