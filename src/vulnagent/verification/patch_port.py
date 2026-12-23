"""Patch verification adapters implementing :class:`PatchVerificationPort`.

Two implementations share one seam so the production graph and the experiment
driver cannot diverge again:

* :class:`ContainerPatchVerificationAdapter` — real container apply/rebuild/PoC/
  regression loop, built on the existing ``ContainerPatchValidator``.
* :class:`SimulatedPatchVerification` — deterministic, read-only, and
  permanently ``simulated=True, verified=False`` so a mock profile can never
  claim a validated fix.

Both are injected through ``bootstrap.build_*_capabilities`` and reached only
when a Task sets ``metadata["enable_patch_verification"] is True``.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from pathlib import Path
from typing import Any

from vulnagent.contracts.patch_verification import (
    PatchVerificationOutcome,
    PatchVerificationRequest,
)

__all__ = [
    "ContainerPatchVerificationAdapter",
    "SimulatedPatchVerification",
    "load_patch_certificate",
]

_DIFF_PREVIEW_CHARS = 4000


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def _sha256_file(path: str | Path) -> str:
    target = Path(path)
    if not target.is_file():
        return ""
    digest = hashlib.sha256()
    with target.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _read_tail(path: str | Path, limit: int = 1200) -> str:
    target = Path(path)
    if not target.is_file():
        return ""
    try:
        text = target.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    return text[-limit:]


def _round_feedback(outcome: PatchVerificationOutcome) -> str:
    """Real observed failure evidence for the next round, never self-assessment."""
    parts = ["reasons=" + ",".join(outcome.reasons or ["unknown"])]
    for label, key in (
        ("apply", "apply"),
        ("compile", "compile"),
        ("poc_after", "poc_after"),
        ("regression", "regression"),
    ):
        tail = _read_tail(outcome.logs.get(key, ""))
        if tail:
            parts.append(f"{label} tail:\n{tail}")
    if outcome.semantic_audit:
        parts.append("semantic_audit=" + json.dumps(
            outcome.semantic_audit, ensure_ascii=False, sort_keys=True)[:800])
    return "\n".join(parts)[:4000]


def load_patch_certificate(path: str | Path) -> dict[str, Any]:
    """Read one ``patch_certificate.json``; ``{}`` when absent or malformed."""
    target = Path(path)
    if not target.is_file():
        return {}
    try:
        value = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


class SimulatedPatchVerification:
    """Deterministic stub: describes what *would* be attempted, claims nothing."""

    def __init__(self, *, reason: str = "simulated_profile") -> None:
        self.reason = reason

    async def verify_and_patch(
        self,
        request: PatchVerificationRequest,
        *,
        context: Any = None,
        llm: Any = None,
    ) -> PatchVerificationOutcome:
        return PatchVerificationOutcome(
            candidate_id=request.candidate_id,
            simulated=True,
            applied=False,
            verified=False,
            fix_validated=False,
            patch_sha256=_sha256_text(request.patch_text),
            poc_sha256=_sha256_file(request.poc_path),
            notes=(
                "simulated patch verification: no container was started and no "
                "build was produced"
            ),
            diff_preview=request.patch_text[:_DIFF_PREVIEW_CHARS],
            reasons=[self.reason],
        )


class ContainerPatchVerificationAdapter:
    """Real adapter: bounded multi-round container patch loop.

    Round 1 uses the supplied patch text or asks the generator once.  A failed
    round's real apply/compile/sanitizer/regression logs become the
    ``PatchDiffAttempt.feedback`` for the next round; no self-assessment and no
    raw tool transcript are promoted to evidence.  The loop is capped by
    ``PatchVerificationRequest.max_rounds`` and by a hard local ceiling of 5.

    ``behavior_reader`` is forwarded to the default validator so the fix gate
    reads functional-regression receipts from an injected independent source;
    nothing supplied by the task itself is trusted.
    """

    def __init__(
        self,
        validator: Any = None,
        *,
        patch_generator: Any = None,
        behavior_reader: Any = None,
        require_observation_bundle: bool = False,
    ) -> None:
        if validator is not None and behavior_reader is not None:
            raise ValueError(
                "pass behavior_reader only when this adapter builds its validator"
            )
        if validator is None:
            from vulnagent.verification.container_patch_validator import (
                ContainerPatchValidator,
            )

            validator = ContainerPatchValidator(
                behavior_reader=behavior_reader,
                require_observation_bundle=require_observation_bundle,
            )
        self.validator = validator
        self.patch_generator = patch_generator
        self.behavior_reader = behavior_reader
        self.require_observation_bundle = bool(require_observation_bundle)

    def _generator(self) -> Any:
        if self.patch_generator is not None:
            return self.patch_generator
        from vulnagent.verification.patch_generator import PatchGenerator

        self.patch_generator = PatchGenerator(mock=False)
        return self.patch_generator

    async def verify_and_patch(
        self,
        request: PatchVerificationRequest,
        *,
        context: Any = None,
        llm: Any = None,
    ) -> PatchVerificationOutcome:
        out_dir = Path(request.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        max_rounds = max(1, min(int(request.max_rounds or 1), 5))
        patch_text = request.patch_text
        notes_prefix = ""
        input_digest = _sha256_file(request.poc_path)
        task_id = str(
            getattr(getattr(context, "task", None), "task_id", "") or "").strip()

        summaries: list[dict[str, Any]] = []
        previous_attempt = None
        last: PatchVerificationOutcome | None = None
        rounds_attempted = 0
        for round_index in range(1, max_rounds + 1):
            rounds_attempted = round_index
            if (round_index == 1 and not patch_text) or round_index > 1:
                if llm is None:
                    break
                from vulnagent.verification.patch_generator import PatchDiffAttempt

                generated = await self._generator().generate_llm_diff(
                    llm=llm,
                    project=request.project,
                    root_cause=request.root_cause,
                    crash_log=request.crash_log,
                    source_context=request.source_context,
                    previous_attempt=(
                        None if round_index == 1 else previous_attempt),
                    round_index=round_index,
                )
                patch_text = generated.diff_text or ""
                notes_prefix = generated.note or ""
            if not patch_text:
                last = PatchVerificationOutcome(
                    candidate_id=request.candidate_id,
                    applied=False,
                    verified=False,
                    fix_validated=False,
                    notes=notes_prefix or "no unified diff was produced",
                    reasons=["no_patch_text"],
                    rounds_attempted=round_index,
                    round_summaries=list(summaries),
                )
                break

            round_dir = out_dir if max_rounds == 1 else out_dir / f"round-{round_index}"
            round_dir.mkdir(parents=True, exist_ok=True)
            last = self._validate_round(
                request,
                patch_text=patch_text,
                round_dir=round_dir,
                input_digest=input_digest,
                task_id=task_id,
            )
            feedback = "" if (
                last.applied and last.verified and last.fix_validated
            ) else _round_feedback(last)
            summaries.append({
                "round_index": round_index,
                "patch_sha256": last.patch_sha256,
                "applied": bool(last.applied),
                "verified": bool(last.verified),
                "fix_validated": bool(last.fix_validated),
                "certificate_path": last.certificate_path,
                "reasons": list(last.reasons),
                "feedback": feedback,
            })
            if last.applied and last.verified and last.fix_validated:
                break
            if round_index >= max_rounds:
                break
            from vulnagent.verification.patch_generator import PatchDiffAttempt

            previous_attempt = PatchDiffAttempt(
                round_index=round_index,
                diff_text=patch_text,
                feedback=feedback,
                applies_cleanly=bool(last.applied),
                compile_ok=(
                    last.compile_rc_ok if isinstance(last.compile_rc_ok, bool) else None),
                crash_cleared=bool(last.replay_clean),
                note=last.notes,
            )

        if last is None:
            last = PatchVerificationOutcome(
                candidate_id=request.candidate_id,
                reasons=["no_patch_text"],
                rounds_attempted=0,
                round_summaries=[],
            )
        rounds_path = out_dir / "rounds.json"
        rounds_path.write_text(
            json.dumps(summaries, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        logs = dict(last.logs)
        logs["rounds"] = str(rounds_path)
        notes = last.notes
        if rounds_attempted > 1:
            notes = f"rounds_attempted={rounds_attempted}; {notes}".strip()
        return replace(
            last,
            notes=notes,
            logs=logs,
            rounds_attempted=rounds_attempted,
            round_summaries=summaries,
        )

    def _validate_round(
        self,
        request: PatchVerificationRequest,
        *,
        patch_text: str,
        round_dir: Path,
        input_digest: str,
        task_id: str,
    ) -> PatchVerificationOutcome:
        outcome = self.validator.validate(
            image=request.image,
            fuzzer=request.fuzzer,
            poc=Path(request.poc_path),
            corpus_dir=Path(request.corpus_dir),
            patch_text=patch_text,
            out_dir=round_dir,
            project=request.project,
            candidate_id=request.candidate_id,
            task_id=task_id,
        )
        certificate = dict(getattr(outcome, "certificate", {}) or {})
        if certificate and (
            certificate.get("candidate_id") != request.candidate_id
            or not input_digest or certificate.get("poc_sha256") != input_digest
            or certificate.get("patch_sha256") != _sha256_text(patch_text.rstrip("\n") + "\n")
            or certificate.get("vuln_build_sha256", "") != outcome.vuln_build_sha256
            or certificate.get("patched_build_sha256", "") != outcome.patched_build_sha256
        ):
            return PatchVerificationOutcome(
                candidate_id=request.candidate_id, reasons=["certificate_identity_mismatch"],
                notes="The recorded patch evidence did not match this request.",
            )
        regression = getattr(outcome, "regression", None)
        cert_logs = dict(certificate.get("logs") or {})
        logs = {
            "apply": str(outcome.artifact_paths.get("apply_log") or cert_logs.get("apply") or ""),
            "compile": str(outcome.artifact_paths.get("compile_log") or cert_logs.get("compile") or ""),
            "poc_after": str(outcome.artifact_paths.get("poc_after_log") or cert_logs.get("poc_after") or ""),
            "regression": str(outcome.artifact_paths.get("regression_log") or cert_logs.get("regression") or ""),
            "leak_poc": str(cert_logs.get("leak_poc") or ""),
            "leak_corpus": str(cert_logs.get("leak_corpus") or ""),
        }
        reasons: list[str] = []
        if not outcome.applies_cleanly:
            reasons.append("patch_did_not_apply_or_build_unchanged")
        semantic = dict(certificate.get("semantic_audit") or {})
        if semantic and not bool(semantic.get("passed", True)):
            flags = ",".join(str(f) for f in semantic.get("flags") or [])
            reasons.append(f"semantic_audit_failed:{flags}")
        if str(certificate.get("leak_check_status") or "") == "leak_detected":
            reasons.append("leak_detected")
        if not bool(getattr(outcome, "poc_no_longer_triggers", False)):
            reasons.append("poc_still_triggers")
        if regression is not None and not bool(regression.fix_validated):
            reasons.append("regression_gate_failed")

        return PatchVerificationOutcome(
            candidate_id=request.candidate_id,
            simulated=False,
            applied=bool(outcome.applies_cleanly),
            verified=outcome.verified is True and certificate.get("verified") is True,
            compile_rc_ok=certificate.get("compile_rc_ok"),
            baseline_confirmed=certificate.get("baseline_confirmed"),
            regression_exit_code=certificate.get("regression_exit_code"),
            replay_clean=certificate.get("replay_clean"),
            regression_gates=dict(certificate.get("regression_gates") or {}),
            behavior_regression=dict(certificate.get("behavior_regression") or {}),
            fix_validated=bool(regression and regression.fix_validated and certificate.get("fix_validated") is True),
            patch_sha256=str(certificate.get("patch_sha256") or ""),
            poc_sha256=str(certificate.get("poc_sha256") or ""),
            vuln_build_sha256=str(outcome.vuln_build_sha256 or ""),
            patched_build_sha256=str(outcome.patched_build_sha256 or ""),
            build_identity_changed=bool(
                certificate.get("build_identity_changed", False)
            ),
            poc_exit_code_before=certificate.get("poc_exit_code_before"),
            poc_exit_code_after=outcome.poc_exit_code,
            ft_baseline=outcome.ft_baseline,
            ft_fixed=outcome.ft_fixed,
            leak_check_status=str(
                certificate.get("leak_check_status") or "not_run"
            ),
            semantic_audit=dict(certificate.get("semantic_audit") or {}),
            notes=str(certificate.get("notes") or outcome.notes or ""),
            logs=logs,
            diff_preview=patch_text[:_DIFF_PREVIEW_CHARS],
            certificate_path=str(outcome.artifact_paths.get("certificate", "")),
            reasons=reasons,
        )
