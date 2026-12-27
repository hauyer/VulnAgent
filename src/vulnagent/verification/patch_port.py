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
import inspect
import json
from dataclasses import replace
from pathlib import Path
from typing import Any, Callable

from vulnagent.contracts.patch_verification import (
    PatchVerificationOutcome,
    PatchVerificationRequest,
)
from vulnagent.utils.patch_acceptance import (
    UnifiedPatchAcceptance,
    evaluate_unified_patch_acceptance,
)

__all__ = [
    "ContainerPatchVerificationAdapter",
    "SimulatedPatchVerification",
    "UnifiedPatchAcceptance",
    "evaluate_unified_patch_acceptance",
    "load_patch_certificate",
    "make_default_stress_evaluator",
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


def make_default_stress_evaluator(
    *,
    docker: str = "docker",
    fuzz_seconds: float = 30.0,
    max_variants: int = 32,
    run_timeout: float = 120.0,
    compile_timeout: float = 600.0,
) -> Callable[..., dict[str, Any]]:
    """Production-ready ``stress_evaluator`` factory emitting identity-bound receipts.

    Spins up an isolated ``WarmArvoContainer(overlay_build=True)`` for the
    validated round, runs ``PatchStressTester`` v3 with cryptographic
    ``identity_binding`` (task, candidate, patch_sha256, patched_build_sha256,
    suite_identity_sha256, observation_manifest_sha256), and fails closed to
    ``unavailable`` when container prerequisites are absent.
    """
    import uuid
    from vulnagent.sandbox.warm_arvo_container import WarmArvoContainer
    from vulnagent.verification.patch_stress_tester import (
        PatchStressTester,
        make_overlay_baseline_replayer,
    )

    def _evaluate(
        *,
        request: PatchVerificationRequest,
        outcome: PatchVerificationOutcome,
        patch_text: str,
        round_dir: Path,
        task_id: str = "",
    ) -> dict[str, Any]:
        poc = Path(request.poc_path)
        corpus = Path(request.corpus_dir)
        if not poc.is_file():
            return {"schema": "patch-stress/3", "status": "unavailable", "reason": "poc_missing"}
        work_dir = Path(round_dir) / "stress-work"
        source_root = Path(round_dir) / "stress-src"
        source_root.mkdir(parents=True, exist_ok=True)
        with WarmArvoContainer(
            image=request.image,
            project=request.project,
            fuzzer=request.fuzzer,
            source_root=source_root,
            work_dir=work_dir,
            corpus_dir=corpus if corpus.is_dir() else None,
            docker=docker,
            overlay_build=True,
            sync_on_start=False,
        ) as warm:
            warm.snapshot_src()
            replayer = make_overlay_baseline_replayer(
                warm, request.project,
                compile_timeout=compile_timeout, run_timeout=run_timeout,
            )
            tester = PatchStressTester(
                warm,
                poc_path=poc,
                work_dir=work_dir,
                fuzz_seconds=fuzz_seconds,
                max_variants=max_variants,
                run_timeout=run_timeout,
                compile_timeout=compile_timeout,
                already_compiled=False,
                crash_log=request.crash_log,
                baseline_replayer=replayer,
                identity_context={
                    "task_id": task_id,
                    "candidate_id": request.candidate_id,
                    "verification_run_id": f"port-stress-{uuid.uuid4().hex[:10]}",
                    "patch_sha256": outcome.patch_sha256,
                    "patched_build_sha256": outcome.patched_build_sha256,
                    "producer_id": "patch-stress-tester/3",
                },
            )
            return tester.run(patch_text, patch_name="stress.patch", apply_patch=True).as_dict()

    return _evaluate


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

    Multi-round calls are driven by :class:`MultiRoundPatchRunner`, the same
    deterministic beam/progressive-base/deep-round policy used by the experiment
    entrypoint.  Round 1 uses the supplied patch text or asks the generator once.
    A failed round's real apply/compile/sanitizer/regression logs become the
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
        beam_width: int = 1,
        planner_round: int = 0,
        stress_evaluator: Any = None,
        pending_usage: Callable[[int], int | None] | None = None,
        max_steps: int = 12,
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
        self.beam_width = max(1, min(int(beam_width), 4))
        self.planner_round = max(0, int(planner_round or 0))
        self.stress_evaluator = stress_evaluator
        self.pending_usage = pending_usage
        self.max_steps = max(1, int(max_steps))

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
        from vulnagent.verification.multi_round_patch_runner import (
            MultiRoundPatchRunner,
            classify_failure_kind,
            extract_crash_signature,
            incremental_kind_for_outcome,
            is_distinct_crash_progression,
            is_ft_collapsed,
            poc_is_clear,
            stress_crashed_count,
            stress_is_clean,
        )
        from vulnagent.verification.patch_beam import (
            PatchBeamCandidate,
            PatchBeamEvaluation,
        )
        from vulnagent.verification.patch_generator import PatchDiffAttempt

        out_dir = Path(request.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        max_rounds = max(1, min(int(request.max_rounds or 1), 5))
        runner = MultiRoundPatchRunner(
            max_rounds=max_rounds,
            beam_width=self.beam_width if max_rounds > 1 else 1,
            planner_round=self.planner_round,
            max_steps=self.max_steps,
        )
        input_digest = _sha256_file(request.poc_path)
        task_id = str(
            getattr(getattr(context, "task", None), "task_id", "") or "").strip()
        # Older injected evaluators take only the four original keyword
        # arguments. Check the signature before invocation, never retry an
        # evaluator that could already have produced external side effects.
        stress_identity = {}
        if task_id and self.stress_evaluator is not None:
            try:
                params = inspect.signature(self.stress_evaluator).parameters.values()
            except (TypeError, ValueError):
                params = ()
            if any(p.kind is inspect.Parameter.VAR_KEYWORD or (
                p.name == "task_id" and p.kind in (
                    inspect.Parameter.KEYWORD_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
            ) for p in params):
                stress_identity["task_id"] = task_id
        summaries: list[dict[str, Any]] = []
        last: PatchVerificationOutcome | None = None
        rounds_attempted = 0
        best_incremental: dict[str, object] | None = None
        last_failure_kind = "boundary"
        baseline_sig = extract_crash_signature(request.crash_log)
        seen_crash_sigs = [baseline_sig] if baseline_sig else []
        stop = False

        generator = self._generator() if llm is not None else None
        generate_signature = (
            inspect.signature(generator.generate_llm_diff)
            if generator is not None else None
        )
        accepts_any_kwargs = bool(
            generate_signature and any(
                parameter.kind is inspect.Parameter.VAR_KEYWORD
                for parameter in generate_signature.parameters.values()
            )
        )

        def supports(name: str) -> bool:
            return bool(
                generate_signature
                and (accepts_any_kwargs or name in generate_signature.parameters)
            )

        for round_index in range(1, max_rounds + 1):
            pending: int | None = None
            if self.pending_usage is not None:
                try:
                    pending = self.pending_usage(round_index)
                except Exception:  # noqa: BLE001 - unknown is not zero
                    pending = None
            deep = runner.deep_round(round_index, pending_attempts=pending)
            if deep.enabled and not deep.allowed:
                summaries.append({
                    "round_index": round_index,
                    "status": "refused",
                    "reasons": ["usage_unresolved"],
                    "pending_attempts": pending,
                })
                refusal = PatchVerificationOutcome(
                    candidate_id=request.candidate_id,
                    applied=False,
                    verified=False,
                    fix_validated=False,
                    reasons=["usage_unresolved"],
                    notes="deep round blocked: pending usage is unknown or nonzero",
                    rounds_attempted=rounds_attempted,
                )
                last = refusal if last is None else replace(
                    last,
                    verified=False,
                    fix_validated=False,
                    reasons=[*last.reasons, "usage_unresolved"],
                    notes=(
                        "deep round blocked: pending usage is unknown or nonzero; "
                        + last.notes
                    ),
                )
                break

            round_parent = runner.best
            round_base = runner.incremental_base(
                best_incremental,
                enabled=True,
                failure_kind=last_failure_kind,
            )
            branches = runner.branches(
                round_index,
                failure_kind=last_failure_kind,
                has_incremental_base=round_base is not None,
                deep_round=deep.enabled,
            )
            produced = False
            for branch_index, branch in enumerate(branches):
                patch_text = (
                    request.patch_text
                    if round_index == 1 and branch_index == 0
                    else ""
                )
                notes_prefix = ""
                previous_attempt = None
                if round_parent is not None:
                    previous_attempt = round_parent[2].get("previous_attempt")
                if previous_attempt is not None:
                    previous_attempt = PatchDiffAttempt(
                        round_index=previous_attempt.round_index,
                        diff_text=previous_attempt.diff_text,
                        feedback=previous_attempt.feedback,
                        applies_cleanly=previous_attempt.applies_cleanly,
                        compile_ok=previous_attempt.compile_ok,
                        crash_cleared=previous_attempt.crash_cleared,
                        note=previous_attempt.note,
                    )
                branch_note = ""
                if branch is not None:
                    branch_note = (
                        f"BEAM STRATEGY #{branch_index + 1} ({branch.name}): "
                        f"{branch.prompt}\n"
                    )
                    if previous_attempt is not None:
                        previous_attempt = replace(
                            previous_attempt,
                            feedback=(branch_note + (previous_attempt.feedback or ""))[:6000],
                        )
                base_note = ""
                if round_base is not None:
                    base_note = (
                        "PROGRESSIVE BASE "
                        f"({round_base.get('kind')}): preserve the compiled "
                        "cumulative patch and add only the next evidence-driven "
                        "repair; do not revert prior valid edits.\n"
                    )
                    if previous_attempt is not None:
                        previous_attempt = replace(
                            previous_attempt,
                            feedback=(base_note + (previous_attempt.feedback or ""))[:6000],
                        )

                if not patch_text:
                    if generator is None:
                        continue
                    kwargs: dict[str, Any] = {
                        "llm": llm,
                        "project": request.project,
                        "root_cause": request.root_cause,
                        "crash_log": request.crash_log[:2200] if deep.enabled else request.crash_log,
                        "source_context": request.source_context[:3000] if deep.enabled else request.source_context,
                        "previous_attempt": previous_attempt,
                        "round_index": round_index,
                    }
                    if deep.enabled and supports("request_options"):
                        kwargs["request_options"] = dict(deep.request_options)
                    if deep.enabled and supports("compact_context"):
                        kwargs["compact_context"] = True
                    if round_base is not None and supports("base_patch_text"):
                        kwargs["base_patch_text"] = str(
                            round_base.get("patch_text") or ""
                        )
                    if supports("prior_observation"):
                        observation = branch_note + base_note + (
                            previous_attempt.feedback
                            if previous_attempt is not None else ""
                        )
                        kwargs["prior_observation"] = observation[
                            :3000 if deep.enabled else 6000
                        ]
                    generated = await generator.generate_llm_diff(**kwargs)
                    patch_text = generated.diff_text or ""
                    notes_prefix = generated.note or ""
                if not patch_text:
                    summaries.append({
                        "round_index": round_index,
                        "branch_index": branch_index,
                        "status": "no_patch_text",
                        "note": notes_prefix or "no unified diff was produced",
                    })
                    continue

                produced = True
                rounds_attempted = round_index
                if max_rounds == 1:
                    round_dir = out_dir
                elif branch_index == 0:
                    round_dir = out_dir / f"round-{round_index}"
                else:
                    round_dir = out_dir / f"round-{round_index}-b{branch_index}"
                round_dir.mkdir(parents=True, exist_ok=True)
                outcome = self._validate_round(
                    request,
                    patch_text=patch_text,
                    round_dir=round_dir,
                    input_digest=input_digest,
                    task_id=task_id,
                )
                last = outcome
                poc_clear = poc_is_clear(outcome)
                stress_record: dict[str, object]
                if self.stress_evaluator is None:
                    stress_record = {
                        "status": "unavailable",
                        "reason": "stress_evaluator_not_configured",
                    }
                elif poc_clear and outcome.leak_check_status == "clean":
                    try:
                        observed = self.stress_evaluator(
                            request=request,
                            outcome=outcome,
                            patch_text=patch_text,
                            round_dir=round_dir,
                            **stress_identity,
                        )
                        if inspect.isawaitable(observed):
                            observed = await observed
                        if hasattr(observed, "as_dict"):
                            observed = observed.as_dict()
                        stress_record = (
                            dict(observed) if isinstance(observed, dict)
                            else {"status": "unavailable"}
                        )
                    except Exception as exc:  # noqa: BLE001 - never fail open
                        stress_record = {
                            "status": "unavailable",
                            "reason": type(exc).__name__,
                        }
                    (round_dir / "stress.json").write_text(
                        json.dumps(stress_record, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8",
                    )
                else:
                    stress_record = {
                        "status": "not_run",
                        "reason": "preconditions_not_met",
                    }
                acceptance = evaluate_unified_patch_acceptance(
                    outcome.as_dict(), stress=stress_record,
                )
                stress_clean = acceptance.stress_clean
                accepted = bool(
                    outcome.applied and outcome.verified and outcome.fix_validated
                )
                if acceptance.stress_rejected:
                    accepted = False
                    outcome = replace(
                        outcome,
                        verified=False,
                        fix_validated=False,
                        strict_verified=False,
                        stress=dict(stress_record),
                        reasons=list(dict.fromkeys([
                            *outcome.reasons,
                            f"stress_failed:{acceptance.stress_status}",
                        ])),
                    )
                    last = outcome
                strict_hit = bool(
                    accepted
                    and self.stress_evaluator is not None
                    and acceptance.strict_verified
                )
                if not acceptance.stress_rejected:
                    outcome = replace(
                        outcome,
                        stress=dict(stress_record),
                        strict_verified=strict_hit,
                    )
                    last = outcome
                evaluation = PatchBeamEvaluation(
                    applied=bool(outcome.applied),
                    verified=bool(outcome.verified),
                    strict_verified=strict_hit,
                    poc_cleared=poc_clear,
                    leak_clean=(outcome.leak_check_status == "clean"),
                    stress_clean=stress_clean,
                    ft_collapsed=is_ft_collapsed(outcome),
                    variant_crashes=stress_crashed_count(stress_record),
                    ft_baseline=outcome.ft_baseline,
                    ft_fixed=outcome.ft_fixed,
                    build_sha256=outcome.patched_build_sha256,
                    reasons=tuple(outcome.reasons),
                )
                feedback = "" if accepted else _round_feedback(outcome)
                previous = PatchDiffAttempt(
                    round_index=round_index,
                    diff_text=patch_text,
                    feedback=feedback,
                    applies_cleanly=bool(outcome.applied),
                    compile_ok=(
                        outcome.compile_rc_ok
                        if isinstance(outcome.compile_rc_ok, bool)
                        else bool(outcome.applied)
                    ),
                    crash_cleared=poc_clear,
                    note=outcome.notes,
                )
                metadata: dict[str, object] = {
                    "outcome": outcome,
                    "previous_attempt": previous,
                    "stress": stress_record,
                }
                candidate = PatchBeamCandidate(
                    diff_text=patch_text,
                    strategy=(branch.name if branch is not None else f"round_{round_index}"),
                    parent_sha256=(
                        round_parent[0].digest if round_parent is not None else ""
                    ),
                    round_index=round_index,
                )
                runner.record(
                    candidate, evaluation, metadata, branch_index=branch_index
                )

                crash_progressed = False
                poc_after = str(outcome.logs.get("poc_after") or "")
                after_text = _read_tail(poc_after, limit=24000)
                if after_text:
                    new_sig = extract_crash_signature(after_text)
                    crash_progressed = is_distinct_crash_progression(
                        new_sig, seen_crash_sigs
                    )
                    if crash_progressed:
                        seen_crash_sigs.append(new_sig)
                kind = incremental_kind_for_outcome(
                    outcome,
                    stress_record,
                    crash_progressed=crash_progressed,
                )
                if kind and runner.accepts_incremental(
                    best_incremental,
                    kind,
                    variant_crashes=evaluation.variant_crashes,
                ):
                    best_incremental = {
                        "kind": kind,
                        "round": round_index,
                        "patch_text": patch_text,
                        "patch_sha256": outcome.patch_sha256,
                        "variant_crashes": evaluation.variant_crashes,
                        "ft_baseline": outcome.ft_baseline,
                        "ft_fixed": outcome.ft_fixed,
                    }
                summaries.append({
                    "round_index": round_index,
                    "branch_index": branch_index,
                    "strategy": candidate.strategy,
                    "patch_sha256": outcome.patch_sha256,
                    "applied": bool(outcome.applied),
                    "verified": bool(outcome.verified),
                    "strict_verified": strict_hit,
                    "fix_validated": bool(outcome.fix_validated),
                    "certificate_path": outcome.certificate_path,
                    "reasons": list(outcome.reasons),
                    "feedback": feedback,
                    "stress_status": acceptance.stress_status,
                    "unified_acceptance": acceptance.as_dict(),
                    "incremental_kind": kind,
                    "deep_round": deep.enabled,
                    "request_options": dict(deep.request_options) if deep.enabled else {},
                })
                if accepted and (
                    self.stress_evaluator is None or stress_clean
                ):
                    stop = True
                    break
            if stop:
                break
            best = runner.best
            if best is not None:
                best_outcome = best[2]["outcome"]
                best_stress = best[2].get("stress")
                last_failure_kind = classify_failure_kind(
                    best_outcome,
                    best_stress if isinstance(best_stress, dict) else None,
                )
            if not produced:
                if last is None:
                    last = PatchVerificationOutcome(
                        candidate_id=request.candidate_id,
                        reasons=["no_patch_text"],
                        notes="no unified diff was produced",
                    )
                break

        best = runner.best
        final = (
            best[2]["outcome"]
            if best is not None
            else last
        )
        if not isinstance(final, PatchVerificationOutcome):
            final = PatchVerificationOutcome(
                candidate_id=request.candidate_id,
                reasons=["no_patch_text"],
            )
        rounds_path = out_dir / "rounds.json"
        rounds_path.write_text(
            json.dumps(summaries, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        policy_path = out_dir / "multi_round_policy.json"
        policy_path.write_text(
            json.dumps(runner.as_dict(), ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        logs = dict(final.logs)
        logs["rounds"] = str(rounds_path)
        logs["multi_round_policy"] = str(policy_path)
        notes = final.notes
        if rounds_attempted > 1:
            notes = f"rounds_attempted={rounds_attempted}; {notes}".strip()
        return replace(
            final,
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

        behavior = dict(certificate.get("behavior_regression") or {})
        for key in ("driver_mode", "coverage_gate_mode", "new_crashes_on_fixed"):
            if key in certificate:
                behavior[key] = certificate.get(key)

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
            behavior_regression=behavior,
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
