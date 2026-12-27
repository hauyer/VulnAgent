"""P0-C: composite verifier that closes the loop in the FORMAL service path.

Before this change the composition root (``bootstrap.build_v03_source_capabilities``)
injected a bare :class:`EvidenceVerifier`, which promotes a candidate to
``CONFIRMED`` as soon as a runtime-proof Evidence type (CRASH_LOG /
STACK_TRACE / SANITIZER_OUTPUT) is present at/above the reliability threshold
-- without reading the raw artifact, verifying its hash, or executing a second
time. :class:`ReplayVerifier` existed but was only wired in teaching demo
scripts.

This wrapper keeps the deterministic rule layer as the first opinion.  It then
uses an independent :class:`ReplayVerifier` second execution in two cases:

* the rule layer CONFIRMED the candidate and it carries a ``replay_context`` --
  the replay is the final word (existing post-hoc re-check); and
* the rule layer did NOT confirm it, but the lead has a usable location and a
  constructible execution input -- replay-as-oracle sends it to a real run
  instead of leaving a static lead as a dead end.

In both cases the verdict rules are identical:

* replay REJECTED (proven harness misuse or signature contradiction) -> REJECTED;
* replay CONFIRMED (clean rebuild, same input, matching signature, real crash
  evidence) -> CONFIRMED with the second-execution evidence ids merged in --
  there is no separate confirmation channel;
* any other replay outcome (``no_crash`` / ``replay_unavailable`` /
  ``budget_exhausted`` / inconclusive) -> UNCERTAIN, annotated with the reason
  under ``metadata["replay_trigger"]``.  A run that did not happen can never be
  read as confirmed, and a lead is never dropped or marked excluded merely
  because execution was unavailable.

When no replay verifier is injected, the base rule layer runs unchanged, so
unit tests that construct a bare ``EvidenceVerifier`` are unaffected.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from vulnagent.contracts import (
    VerificationContext,
    VerificationResult,
    VulnerabilityCandidate,
    VulnerabilityStatus,
)
from vulnagent.verification.certificate import (
    CERTIFICATE_SCHEMA,
    ExecutionCertificate,
    build_certificate_from_artifacts,
    verify_certificate,
)
from vulnagent.verification.evidence_verifier import EvidenceVerifier
from vulnagent.verification.replay_verifier import ReplayVerifier


class ReplayBackedVerifier:
    """Rule-layer verdict gated by an independent second execution.

    By default (``require_independent_replay=True``) a rule-layer CONFIRMED
    that cannot be independently re-executed is DOWNGRADED to UNCERTAIN with
    ``failure_classification=insufficient_evidence`` -- a verdict that rests
    only on the supplied evidence and a call-site claim is never allowed to
    stand as CONFIRMED on the formal service path.
    """

    def __init__(
        self,
        base: EvidenceVerifier | None = None,
        replay: ReplayVerifier | None = None,
        *,
        artifact_root: str | Path | None = None,
        require_independent_replay: bool = True,
        require_execution_certificate: bool = False,
    ) -> None:
        self._base = base or EvidenceVerifier(
            artifact_root=artifact_root,
            enforce_artifact_identity=artifact_root is not None,
        )
        self._replay = replay
        self._require_replay = require_independent_replay
        self._require_certificate = require_execution_certificate

    @staticmethod
    def _has_replay_config(candidate: VulnerabilityCandidate, context: VerificationContext) -> bool:
        cfg = candidate.metadata.get("replay_context")
        if not isinstance(cfg, dict):
            cfg = context.metadata.get("replay_config")
        return isinstance(cfg, dict) and bool(cfg)

    # -- execution certificate gate ---------------------------------------
    #
    # A dynamic CONFIRMED must be backed by an ``ExecutionCertificate`` whose
    # hashes are recomputed from disk (poc.bin, sanitizer log, immutable image
    # digests, >=2 independent reproductions, crash exit code on the vulnerable
    # build and exit 0 on the fixed build). Without it the verdict is
    # downgraded to UNCERTAIN -- a run that cannot be re-derived from disk is
    # never allowed to become "confirmed" just because a summary said so.

    _CERT_CRASH_CODES = frozenset({1, 77, 134, 139})

    @staticmethod
    def _digest_hex(value: object) -> str:
        if not isinstance(value, str):
            return ""
        text = value.strip().lower()
        if text.startswith("sha256:"):
            text = text[len("sha256:"):]
        if len(text) == 64 and all(ch in "0123456789abcdef" for ch in text):
            return text
        return ""

    @staticmethod
    def _sanitizer_log_from_evidence(evidence: object) -> tuple[str, str]:
        """First evidence artifact carrying a sanitizer report, plus its hash.

        The recorded ``sha256`` travels with the artifact so a later edit of the
        log is detectable: the gate recomputes the hash from disk and compares.
        """

        items = evidence if isinstance(evidence, list) else []
        for item in items:
            if not isinstance(item, dict):
                continue
            recorded = ""
            nested = item.get("data")
            if isinstance(nested, dict):
                value = nested.get("sha256")
                if isinstance(value, str):
                    recorded = value
            candidates = [item.get("artifact_path")]
            if isinstance(nested, dict):
                candidates.append(nested.get("artifact_path"))
            for candidate in candidates:
                if not isinstance(candidate, str) or not candidate.strip():
                    continue
                path = Path(candidate)
                if not path.is_file():
                    continue
                try:
                    text = path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                if "Sanitizer" in text:
                    return str(path), recorded
        return "", ""

    def _certificate_from_replay(
        self, candidate: VulnerabilityCandidate, metadata: dict
    ) -> tuple[ExecutionCertificate | None, dict[str, object]]:
        replay_meta = metadata.get("replay_metadata")
        if not isinstance(replay_meta, dict):
            replay_meta = {}
        manifest = replay_meta.get("sealed_image")
        if not isinstance(manifest, dict):
            manifest = {}
        identity = manifest.get("image_identity")
        if not isinstance(identity, dict):
            identity = {}
        reasons: list[str] = []
        vul_digest = self._digest_hex(identity.get("digest")) or self._digest_hex(
            identity.get("image_id")
        )
        fix_digest = self._digest_hex(identity.get("fix_digest"))
        if not vul_digest:
            reasons.append("missing vuln_build_sha256 (no immutable image digest)")
        poc_path = manifest.get("poc_path")
        if not isinstance(poc_path, str) or not poc_path.strip():
            poc_path = ""
            reasons.append("missing poc_path")
        sanitizer_path, sanitizer_recorded = self._sanitizer_log_from_evidence(
            replay_meta.get("generated_evidence")
            or metadata.get("generated_evidence")
        )
        if not sanitizer_path:
            reasons.append("missing sanitizer_report")
        repro_count = manifest.get("repro_count")
        if not isinstance(repro_count, int):
            repro_count = int(manifest.get("repro_count") or 0)
            if repro_count <= 0:
                reasons.append("missing repro_count")
        vul_exit = manifest.get("exit_code")
        if not isinstance(vul_exit, int):
            vul_exit = -1
            reasons.append("missing vul_exit_code")
        fix_exit = manifest.get("fix_exit_code")
        if not isinstance(fix_exit, int):
            fix_exit = 0 if manifest.get("fix_validated") is True else None
        judge_exit = manifest.get("judge_exit_code")
        root_cause = (
            candidate.metadata.get("root_cause_key")
            or manifest.get("root_cause_key")
            or ""
        )
        if not str(root_cause).strip():
            reasons.append("missing root_cause_fingerprint")
        provenance = (
            candidate.metadata.get("poc_provenance")
            or manifest.get("poc_provenance")
            or "independent_replay"
        )
        if not vul_digest or not poc_path or not sanitizer_path:
            return None, {
                "certificate_reasons": reasons,
                "poc_path": poc_path,
                "sanitizer_report_path": sanitizer_path,
            }
        cert = build_certificate_from_artifacts(
            task_id=candidate.task_id,
            vulnerability_id=candidate.vulnerability_id,
            vuln_build_sha256=vul_digest,
            fix_build_sha256=fix_digest or None,
            poc_path=poc_path,
            sanitizer_report_path=sanitizer_path,
            root_cause_fingerprint=str(root_cause),
            repro_count=repro_count,
            vul_exit_code=vul_exit,
            fix_exit_code=fix_exit,
            judge_exit_code=judge_exit if isinstance(judge_exit, int) else None,
            poc_provenance=str(provenance),
        )
        # A certificate whose hashes are recomputed from disk still has to agree
        # with what the run itself recorded; otherwise a post-hoc edit of
        # poc.bin / the sanitizer log would be hashed and "verified" as-is.
        expected_poc = self._digest_hex(manifest.get("poc_sha256"))
        if expected_poc and expected_poc != cert.poc_sha256:
            reasons.append(
                "poc_sha256 mismatch between run manifest and disk bytes"
            )
        expected_log = self._digest_hex(sanitizer_recorded)
        if expected_log and expected_log != cert.sanitizer_report_sha256:
            reasons.append(
                "sanitizer_report_sha256 mismatch between evidence and disk bytes"
            )
        return cert, {
            "certificate_reasons": reasons,
            "poc_path": poc_path,
            "sanitizer_report_path": sanitizer_path,
        }

    def _certificate_gate(
        self, candidate: VulnerabilityCandidate, confirmed: VerificationResult
    ) -> VerificationResult:
        if not self._require_certificate:
            return confirmed
        metadata = dict(confirmed.metadata)
        cert, info = self._certificate_from_replay(candidate, metadata)
        reasons = list(info.get("certificate_reasons") or [])
        del info["certificate_reasons"]
        ok = False
        if cert is not None:
            ok, verify_reasons = verify_certificate(
                cert,
                require_fix_clean=True,
                poc_path=info.get("poc_path") or None,
                sanitizer_report_path=info.get("sanitizer_report_path") or None,
            )
            reasons.extend(verify_reasons)
            metadata["execution_certificate"] = cert.to_dict()
        ok = bool(ok) and not reasons
        metadata["certificate_reasons"] = reasons
        metadata["certificate_verified"] = bool(ok)
        metadata["certificate_schema"] = CERTIFICATE_SCHEMA
        if ok:
            return confirmed.model_copy(update={"metadata": metadata})
        metadata["failure_classification"] = "certificate_not_verified"
        metadata["certificate_downgraded"] = True
        return VerificationResult(
            vulnerability_id=confirmed.vulnerability_id,
            task_id=confirmed.task_id,
            status=VulnerabilityStatus.UNCERTAIN,
            confidence=confirmed.confidence,
            rationale=(
                confirmed.rationale
                + " The dynamic replay verdict could not be backed by an "
                "execution certificate recomputed from disk ("
                + "; ".join(reasons[:4])
                + "); the verdict is downgraded to UNCERTAIN."
            ),
            evidence_ids=list(confirmed.evidence_ids),
            metadata=metadata,
        )

    async def verify(
        self,
        candidate: VulnerabilityCandidate,
        context: VerificationContext,
    ) -> VerificationResult:
        result = await self._verify(candidate, context)
        metadata = dict(result.metadata)
        remaining = metadata.get("verification_budget_remaining_ms")
        if remaining is None:
            replay_metadata = metadata.get("replay_metadata")
            if isinstance(replay_metadata, dict):
                remaining = replay_metadata.get("verification_budget_remaining_ms")
        if remaining is None and "verification_reserve_ms" in context.metadata:
            # No independent replay ran, so the original reserve is still
            # available. ReplayVerifier results carry the settled amount.
            remaining = context.metadata.get("verification_reserve_ms")
        if remaining is not None:
            try:
                metadata["verification_budget_remaining_ms"] = (
                    0 if isinstance(remaining, bool) else max(0, int(remaining))
                )
            except (TypeError, ValueError):
                metadata["verification_budget_remaining_ms"] = 0
        elif "verification_reserve_ms" in context.metadata:
            metadata["verification_budget_remaining_ms"] = 0
        return result.model_copy(update={"metadata": metadata})

    async def _verify(
        self,
        candidate: VulnerabilityCandidate,
        context: VerificationContext,
    ) -> VerificationResult:
        base_result = await self._base.verify(candidate, context)

        if base_result.status != VulnerabilityStatus.CONFIRMED:
            # Inverted trigger (replay-as-oracle): an UNCONFIRMED static lead
            # with a usable location and a constructible execution input is sent
            # to a real run instead of waiting to be CONFIRMED first.  The run's
            # own result remains the only possible source of CONFIRMED -- the
            # rule layer is never promoted here.
            if self._should_replay_unconfirmed(candidate, context, base_result):
                return await self._verify_unconfirmed(candidate, context, base_result)
            return base_result

        if self._replay is None or not self._has_replay_config(candidate, context):
            # No independent execution available.  On the formal service path a
            # rule-layer CONFIRMED without an independent second run must NOT
            # stand: downgrade to UNCERTAIN and tag it insufficient_evidence.
            # This is the P0-3 gate -- "a model summary or a caller claim" can
            # never be a CONFIRMED.
            if self._require_replay:
                return VerificationResult(
                    vulnerability_id=candidate.vulnerability_id,
                    task_id=candidate.task_id,
                    status=VulnerabilityStatus.UNCERTAIN,
                    confidence=base_result.confidence,
                    rationale=(
                        base_result.rationale
                        + " Independent second execution was not available for "
                        "this candidate; on the formal service path the verdict "
                        "is downgraded to UNCERTAIN rather than left CONFIRMED."
                    ),
                    evidence_ids=list(base_result.evidence_ids),
                    metadata={
                        **dict(base_result.metadata),
                        "replay_backed": True,
                        "replay_status": "not_executed",
                        "failure_classification": "insufficient_evidence",
                        "missing_independent_replay": True,
                    },
                )
            return self._annotate(base_result, replayed=False)

        replay_result = await self._replay.verify(candidate, context)

        if replay_result.status == VulnerabilityStatus.REJECTED:
            # Independent clean rebuild + same input did NOT reproduce the
            # fault, or the sanitizer signature contradicts the candidate CWE.
            # The rule-layer CONFIRMED is overturned by the stronger evidence.
            return replay_result

        if replay_result.status == VulnerabilityStatus.CONFIRMED:
            # Merge the second-execution evidence ids so the report can walk
            # from the verdict back to the independent run's raw output.
            merged = list(dict.fromkeys(
                [*base_result.evidence_ids, *replay_result.evidence_ids]
            ))
            # Section 4-A: surface the replay comparison and its independent
            # run identity on the verdict itself (verdict.metadata["replay"] /
            # ["independent_run_id"]) in addition to the nested blob.
            replay_meta = replay_result.metadata.get("replay")
            merged_metadata = {
                **dict(base_result.metadata),
                "replay_backed": True,
                "replay_status": "confirmed",
                "replay_metadata": dict(replay_result.metadata),
                "failure_classification": "target_fault",
            }
            if isinstance(replay_result.metadata.get("crash_lifecycle"), dict):
                merged_metadata["crash_lifecycle"] = dict(
                    replay_result.metadata["crash_lifecycle"]
                )
            if isinstance(replay_meta, dict):
                merged_metadata["replay"] = dict(replay_meta)
                # Section 4-D: surface the four-tuple as SEPARATE top-level
                # fields on the final verdict metadata (never collapsed into a
                # single boolean).
                for key in (
                    "fault_reproduced", "root_cause_supported",
                    "fix_validated", "course_judge_status",
                ):
                    if key in replay_meta:
                        merged_metadata[key] = replay_meta[key]
            rec = replay_result.metadata.get("verification_record")
            if isinstance(rec, dict):
                merged_metadata["verification_record"] = dict(rec)
            if replay_result.metadata.get("independent_run_id"):
                merged_metadata["independent_run_id"] = (
                    replay_result.metadata["independent_run_id"]
                )
            confirmed = VerificationResult(
                vulnerability_id=candidate.vulnerability_id,
                task_id=candidate.task_id,
                status=VulnerabilityStatus.CONFIRMED,
                confidence=max(base_result.confidence, replay_result.confidence),
                rationale=(
                    base_result.rationale
                    + " Independent clean rebuild with the same input reproduced "
                    "the fault and the sanitizer signature was cross-checked "
                    "against the candidate root cause."
                ),
                evidence_ids=merged,
                metadata=merged_metadata,
            )
            return self._certificate_gate(candidate, confirmed)

        # Replay UNCERTAIN covers several materially different outcomes:
        # execution unavailable, fault not reproduced, or fault reproduced
        # without enough evidence to validate the fix. Keep those outcomes
        # distinct in both rationale and classification.
        result = self._annotate(base_result, replayed=False, replay=replay_result)
        meta = dict(result.metadata)
        if isinstance(replay_result.metadata.get("crash_lifecycle"), dict):
            # Keep the lifecycle at the normal VerificationResult boundary so
            # VerificationAgent and ReportAgent do not need adapter-specific
            # unwrapping of replay_metadata.
            meta["crash_lifecycle"] = dict(
                replay_result.metadata["crash_lifecycle"]
            )
        # Section 4-A: a specific identity-binding failure from the replay
        # (input_identity_mismatch / source_identity_mismatch /
        # fixed_source_identity_mismatch / evidence_artifact_*) is preserved
        # instead of being collapsed into the generic harness_env_fault label.
        replay_meta = replay_result.metadata.get("replay")
        replay_classification = replay_result.metadata.get("failure_classification")
        if isinstance(replay_meta, dict):
            for key in (
                "fault_reproduced", "root_cause_supported",
                "fix_validated", "course_judge_status",
            ):
                if key in replay_meta:
                    meta[key] = replay_meta[key]
        rec = replay_result.metadata.get("verification_record")
        if isinstance(rec, dict):
            meta["verification_record"] = dict(rec)
        fault_reproduced = (
            replay_meta.get("fault_reproduced")
            if isinstance(replay_meta, dict)
            else None
        )
        if not isinstance(fault_reproduced, bool) and isinstance(rec, dict):
            fault_reproduced = rec.get("fault_reproduced")
        root_cause_supported = (
            replay_meta.get("root_cause_supported")
            if isinstance(replay_meta, dict)
            else None
        )
        if not isinstance(root_cause_supported, bool) and isinstance(rec, dict):
            root_cause_supported = rec.get("root_cause_supported")
        fix_validated = (
            replay_meta.get("fix_validated")
            if isinstance(replay_meta, dict)
            else None
        )
        if not isinstance(fix_validated, bool) and isinstance(rec, dict):
            fix_validated = rec.get("fix_validated")
        if not isinstance(fault_reproduced, bool):
            fault_reproduced = None
        if not isinstance(root_cause_supported, bool):
            root_cause_supported = None
        if not isinstance(fix_validated, bool):
            fix_validated = None

        # A generic environment label is wrong once the independent run has
        # demonstrably reproduced the fault and compared the fixed build.
        # Preserve specific replay errors; derive a precise category only
        # when the replay adapter supplied no category or its generic fallback.
        classification = replay_classification
        if classification in (None, "", "harness_env_fault"):
            if fault_reproduced is True and root_cause_supported is True:
                classification = {
                    None: "fix_validation_inconclusive",
                    False: "fix_validation_failed",
                    True: "verification_state_inconsistent",
                }[fix_validated]
            elif fault_reproduced is True:
                classification = (
                    "root_cause_unsupported"
                    if root_cause_supported is False
                    else "root_cause_inconclusive"
                )
            elif fault_reproduced is False:
                classification = "replay_not_reproduced"
            else:
                classification = "harness_env_fault"
        meta["failure_classification"] = classification

        fix_unvalidated = (
            fault_reproduced is True and root_cause_supported is True
            and fix_validated is not True
        )
        if fix_unvalidated:
            fixed_compared = (
                replay_meta.get("fixed_compared")
                if isinstance(replay_meta, dict)
                else None
            )
            fixed_terminal = (
                replay_meta.get("fixed_terminal_state")
                if isinstance(replay_meta, dict)
                else None
            )
            if fix_validated is None and fixed_compared is True:
                if fixed_terminal in ("normal", "clean", "normal_exit"):
                    fix_detail = (
                        "the fixed build exited normally on the same input, "
                        "but no legal regression sample verified normal "
                        "functionality"
                    )
                else:
                    fix_detail = (
                        "the fixed comparison ran, but its result did not "
                        "establish normal functionality"
                    )
            elif fix_validated is None:
                fix_detail = "no fixed-source comparison was available"
            else:
                fix_detail = (
                    "the fixed comparison failed to validate the fix"
                    + (f" ({classification})" if classification else "")
                )
            note = (
                " Independent replay reproduced the fault with a "
                "corroborated root cause, but the fix remains unvalidated: "
                f"{fix_detail}; the verdict stays UNCERTAIN "
                "(故障重现、修复未验证)."
            )
        elif fault_reproduced is True and root_cause_supported is False:
            note = (
                " Independent replay reproduced a fault, but the candidate "
                "root cause was contradicted by independent evidence; the verdict "
                "stays UNCERTAIN."
            )
        elif fault_reproduced is True and root_cause_supported is None:
            note = (
                " Independent replay reproduced a fault, but there is not "
                "enough independent evidence to assess the candidate root "
                "cause; the verdict stays UNCERTAIN."
            )
        elif (
            fault_reproduced is True
            and root_cause_supported is True
            and fix_validated is True
        ):
            note = (
                " Independent replay metadata reports the fault, root cause, "
                "and fix as validated, but the replay result is UNCERTAIN; "
                "the state inconsistency requires review and is not promoted."
            )
        elif fault_reproduced is True:
            note = (
                " Independent replay reproduced a fault but returned an "
                "inconsistent root-cause state; the verdict stays UNCERTAIN."
            )
        elif fault_reproduced is False:
            note = (
                " Independent replay ran but did not reproduce the fault; "
                "the verdict stays UNCERTAIN because the replay outcome was "
                "inconclusive."
            )
        else:
            note = (
                " Independent second execution could not run (environment/"
                "toolchain failure); the verdict is downgraded to UNCERTAIN "
                "rather than left CONFIRMED."
            )
        return VerificationResult(
            vulnerability_id=result.vulnerability_id,
            task_id=result.task_id,
            status=VulnerabilityStatus.UNCERTAIN,
            confidence=result.confidence,
            rationale=result.rationale + note,
            evidence_ids=list(result.evidence_ids),
            metadata=meta,
        )

    # -- replay-as-oracle: send an unconfirmed static lead to a real run ------
    def _should_replay_unconfirmed(
        self,
        candidate: VulnerabilityCandidate,
        context: VerificationContext,
        base_result: VerificationResult,
    ) -> bool:
        """Whether an unconfirmed lead should be exercised by a real replay.

        Requires (i) a replay adapter, (ii) a location, and (iii) a
        constructible/authorized execution input.  A lead without an input is
        not executed -- it simply keeps its honest UNCERTAIN verdict.
        """
        if self._replay is None:
            return False
        if base_result.status not in (
            VulnerabilityStatus.UNCERTAIN,
            VulnerabilityStatus.CANDIDATE,
        ):
            return False
        location = candidate.location
        if location is None or not getattr(location, "file_path", ""):
            return False
        return self._has_replay_config(candidate, context)

    async def _verify_unconfirmed(
        self,
        candidate: VulnerabilityCandidate,
        context: VerificationContext,
        base_result: VerificationResult,
    ) -> VerificationResult:
        """Execute an unconfirmed static lead once and apply the existing rules.

        Confirmation still only comes from ``replay_result.status`` being
        CONFIRMED (the same channel as the confirmed-base path).  Any other
        outcome is annotated and stays UNCERTAIN: never "didn't run = confirmed",
        and never dropping/rejecting the lead just because execution failed.
        """
        replay_result = await self._replay.verify(candidate, context)
        if replay_result.status == VulnerabilityStatus.CONFIRMED:
            return self._confirm_from_unconfirmed_replay(
                candidate, base_result, replay_result,
            )
        if replay_result.status == VulnerabilityStatus.REJECTED:
            classification = replay_result.metadata.get("failure_classification")
            fault = self._replay_fault(replay_result)
            if classification == "harness_invalid" or fault is True:
                # A definitive target-side rejection (the harness was proven
                # invalid, or a reproduced fault contradicts the claimed root)
                # is a real determination, not an inability to run.
                metadata = dict(replay_result.metadata)
                metadata.setdefault(
                    "replay_trigger",
                    {
                        "attempted": True,
                        "outcome": "rejected",
                        "reason": classification,
                    },
                )
                return replay_result.model_copy(update={"metadata": metadata})
            # A clean run that simply did not crash must NOT exclude the lead:
            # the oracle ran but produced no fault -> UNCERTAIN (no_crash).
            return self._annotate_unconfirmed(base_result, replay_result)
        return self._annotate_unconfirmed(base_result, replay_result)

    @staticmethod
    def _replay_fault(replay_result: VerificationResult) -> bool | None:
        """Read the reproduced-fault flag from either replay metadata shape."""
        replay_meta = replay_result.metadata.get("replay")
        record = replay_result.metadata.get("verification_record")
        fault = (
            replay_meta.get("fault_reproduced")
            if isinstance(replay_meta, dict)
            else None
        )
        if not isinstance(fault, bool) and isinstance(record, dict):
            fault = record.get("fault_reproduced")
        return fault if isinstance(fault, bool) else None

    @staticmethod
    def _trigger_outcome(replay_result: VerificationResult) -> str:
        """Map a replay result to one of the required trigger outcomes."""
        classification = replay_result.metadata.get("failure_classification")
        if classification == "budget_exhausted":
            return "budget_exhausted"
        fault = ReplayBackedVerifier._replay_fault(replay_result)
        if fault is False:
            return "no_crash"
        if fault is True:
            # Ran and reproduced a fault, but not enough to confirm (e.g. the
            # fix could not be validated).  Not a run failure.
            return "inconclusive"
        return "replay_unavailable"

    def _confirm_from_unconfirmed_replay(
        self,
        candidate: VulnerabilityCandidate,
        base_result: VerificationResult,
        replay_result: VerificationResult,
    ) -> VerificationResult:
        """Promote an unconfirmed lead only because the replay itself confirmed.

        This has the same shape as the confirmed-base merge, but a fresh
        rationale (the base rationale explicitly says a static lead cannot be
        confirmed) and an explicit ``replay_trigger`` audit block.
        """
        merged = list(dict.fromkeys(
            [*base_result.evidence_ids, *replay_result.evidence_ids]
        ))
        replay_meta = replay_result.metadata.get("replay")
        metadata = {
            **dict(base_result.metadata),
            "replay_backed": True,
            "replay_status": "confirmed",
            "replay_metadata": dict(replay_result.metadata),
            "failure_classification": "target_fault",
            "replay_trigger": {
                "attempted": True,
                "outcome": "confirmed",
                "reason": "the replay reproduced the fault",
            },
        }
        if isinstance(replay_result.metadata.get("crash_lifecycle"), dict):
            metadata["crash_lifecycle"] = dict(
                replay_result.metadata["crash_lifecycle"]
            )
        if isinstance(replay_meta, dict):
            metadata["replay"] = dict(replay_meta)
            for key in (
                "fault_reproduced", "root_cause_supported",
                "fix_validated", "course_judge_status",
            ):
                if key in replay_meta:
                    metadata[key] = replay_meta[key]
        record = replay_result.metadata.get("verification_record")
        if isinstance(record, dict):
            metadata["verification_record"] = dict(record)
        if replay_result.metadata.get("independent_run_id"):
            metadata["independent_run_id"] = replay_result.metadata[
                "independent_run_id"
            ]
        return VerificationResult(
            vulnerability_id=candidate.vulnerability_id,
            task_id=candidate.task_id,
            status=VulnerabilityStatus.CONFIRMED,
            confidence=max(base_result.confidence, replay_result.confidence),
            rationale=(
                "Unconfirmed static lead was sent to an independent execution; "
                "the run reproduced the fault and the sanitizer signature was "
                "cross-checked against the candidate root cause."
            ),
            evidence_ids=merged,
            metadata=metadata,
        )

    def _annotate_unconfirmed(
        self,
        base_result: VerificationResult,
        replay_result: VerificationResult,
    ) -> VerificationResult:
        """Keep the lead as UNCERTAIN and record why the run did not confirm."""
        annotated = self._annotate(base_result, replayed=False, replay=replay_result)
        metadata = dict(annotated.metadata)
        outcome = self._trigger_outcome(replay_result)
        classification = replay_result.metadata.get("failure_classification")
        metadata["failure_classification"] = classification or outcome
        metadata["replay_trigger"] = {
            "attempted": True,
            "outcome": outcome,
            "reason": classification or replay_result.rationale,
            "independent_run_id": replay_result.metadata.get("independent_run_id"),
        }
        note = {
            "budget_exhausted": (
                " The lead was sent to an independent execution, but the "
                "verification budget was exhausted; the verdict stays UNCERTAIN."
            ),
            "no_crash": (
                " The independent execution ran but did not reproduce the "
                "fault (no crash); the verdict stays UNCERTAIN."
            ),
            "inconclusive": (
                " The independent execution reproduced a fault but did not "
                "establish a confirmation; the verdict stays UNCERTAIN."
            ),
            "replay_unavailable": (
                " The independent execution could not run (environment/"
                "toolchain unavailable); the verdict stays UNCERTAIN."
            ),
        }.get(outcome, "")
        return VerificationResult(
            vulnerability_id=annotated.vulnerability_id,
            task_id=annotated.task_id,
            status=VulnerabilityStatus.UNCERTAIN,
            confidence=annotated.confidence,
            rationale=annotated.rationale + note,
            evidence_ids=list(annotated.evidence_ids),
            metadata=metadata,
        )

    @staticmethod
    def _annotate(
        result: VerificationResult,
        *,
        replayed: bool,
        replay: VerificationResult | None = None,
    ) -> VerificationResult:
        meta = dict(result.metadata)
        meta["replay_backed"] = True
        fault_observed: bool | None = True if replayed else None
        if replay is not None:
            meta["replay_metadata"] = dict(replay.metadata)
            # Section 4-A: surface the replay comparison and its independent
            # run identity on the verdict itself, so consumers read
            # verdict.metadata["replay"]["replayed_crash"] / replay_output_path
            # and verdict.metadata["independent_run_id"] without unwrapping the
            # nested blob.
            replay_facts = replay.metadata.get("replay")
            if isinstance(replay_facts, dict):
                meta["replay"] = dict(replay_facts)
                fact = replay_facts.get("fault_reproduced")
                if isinstance(fact, bool):
                    fault_observed = fact
            verification_record = replay.metadata.get("verification_record")
            if isinstance(verification_record, dict):
                fact = verification_record.get("fault_reproduced")
                if isinstance(fact, bool):
                    fault_observed = fact
            if replay.metadata.get("independent_run_id"):
                meta["independent_run_id"] = replay.metadata["independent_run_id"]
        meta["replay_status"] = (
            "reproduced" if fault_observed is True
            else "not_reproduced" if fault_observed is False
            else "not_executed"
        )
        return VerificationResult(
            vulnerability_id=result.vulnerability_id,
            task_id=result.task_id,
            status=result.status,
            confidence=result.confidence,
            rationale=result.rationale + (
                "" if fault_observed is True
                else (
                    " Note: the independent second execution ran but did not "
                    "reproduce the fault; this verdict remains UNCERTAIN and "
                    "does not claim a reproduced crash."
                    if fault_observed is False
                    else (
                        " Note: independent second execution was not available "
                        "for this candidate; the verdict rests on the supplied "
                        "evidence and has not been re-observed."
                        if replay is None else ""
                    )
                )
            ),
            evidence_ids=list(result.evidence_ids),
            metadata=meta,
        )
