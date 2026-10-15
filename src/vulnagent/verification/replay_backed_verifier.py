"""P0-C: composite verifier that closes the loop in the FORMAL service path.

Before this change the composition root (``bootstrap.build_v03_source_capabilities``)
injected a bare :class:`EvidenceVerifier`, which promotes a candidate to
``CONFIRMED`` as soon as a runtime-proof Evidence type (CRASH_LOG /
STACK_TRACE / SANITIZER_OUTPUT) is present at/above the reliability threshold
-- without reading the raw artifact, verifying its hash, or executing a second
time. :class:`ReplayVerifier` existed but was only wired in teaching demo
scripts.

This wrapper keeps the deterministic rule layer as the first opinion, then, for
every candidate the rule layer would CONFIRM **and** which carries a
``replay_context``, delegates the final word to an independent
:class:`ReplayVerifier` second execution:

* replay REJECTED (no reproduction or signature contradiction) -> REJECTED;
* replay CONFIRMED (clean rebuild, same input, matching signature) -> CONFIRMED
  with the second-execution evidence ids merged in;
* replay UNCERTAIN (build/run environment failure) -> the rule-layer verdict
  is kept, but metadata records that independent re-execution could not run,
  so the report never pretends the fault was re-observed.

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
    ) -> None:
        self._base = base or EvidenceVerifier(
            artifact_root=artifact_root,
            enforce_artifact_identity=artifact_root is not None,
        )
        self._replay = replay
        self._require_replay = require_independent_replay

    @staticmethod
    def _has_replay_config(candidate: VulnerabilityCandidate, context: VerificationContext) -> bool:
        cfg = candidate.metadata.get("replay_context")
        if not isinstance(cfg, dict):
            cfg = context.metadata.get("replay_config")
        return isinstance(cfg, dict) and bool(cfg)

    async def verify(
        self,
        candidate: VulnerabilityCandidate,
        context: VerificationContext,
    ) -> VerificationResult:
        base_result = await self._base.verify(candidate, context)

        # Only a rule-layer CONFIRMED is worth independently re-executing.
        # Anything else is already REJECTED / UNCERTAIN and a second run would
        # not rescue it; leave it to the rule layer.
        if base_result.status != VulnerabilityStatus.CONFIRMED:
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
            return VerificationResult(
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

        # replay UNCERTAIN: either the independent second run could not
        # execute (environment failure), OR -- section 4-D -- the fault WAS
        # reproduced with a corroborated root cause but the fix was never
        # validated (missing fixed_sources / fixed build failed / fixed still
        # crashes / abnormal exit).  Both stay UNCERTAIN; the four-tuple is
        # surfaced as separate fields so the report can tell them apart.
        result = self._annotate(base_result, replayed=False, replay=replay_result)
        meta = dict(result.metadata)
        # Section 4-A: a specific identity-binding failure from the replay
        # (input_identity_mismatch / source_identity_mismatch /
        # fixed_source_identity_mismatch / evidence_artifact_*) is preserved
        # instead of being collapsed into the generic harness_env_fault label.
        replay_classification = replay_result.metadata.get("failure_classification")
        meta["failure_classification"] = replay_classification or "harness_env_fault"
        replay_meta = replay_result.metadata.get("replay")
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
        fix_unvalidated = (
            isinstance(replay_meta, dict)
            and replay_meta.get("fault_reproduced") is True
            and replay_meta.get("root_cause_supported") is True
        )
        if fix_unvalidated:
            note = (
                " Independent replay reproduced the fault with a corroborated "
                "root cause, but the fix was NOT validated (missing "
                "fixed_sources / fixed build failed / fixed still crashes / "
                "abnormal exit); the verdict stays UNCERTAIN "
                "(故障重现、修复未验证)."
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

    @staticmethod
    def _annotate(
        result: VerificationResult,
        *,
        replayed: bool,
        replay: VerificationResult | None = None,
    ) -> VerificationResult:
        meta = dict(result.metadata)
        meta["replay_backed"] = True
        meta["replay_status"] = "reproduced" if replayed else "not_executed"
        if replay is not None:
            meta["replay_metadata"] = dict(replay.metadata)
            # Section 4-A: surface the replay comparison and its independent
            # run identity on the verdict itself, so consumers read
            # verdict.metadata["replay"]["replayed_crash"] / replay_output_path
            # and verdict.metadata["independent_run_id"] without unwrapping the
            # nested blob.
            if isinstance(replay.metadata.get("replay"), dict):
                meta["replay"] = dict(replay.metadata["replay"])
            if replay.metadata.get("independent_run_id"):
                meta["independent_run_id"] = replay.metadata["independent_run_id"]
        return VerificationResult(
            vulnerability_id=result.vulnerability_id,
            task_id=result.task_id,
            status=result.status,
            confidence=result.confidence,
            rationale=result.rationale + (
                "" if replayed
                else " Note: independent second execution was not available for "
                   "this candidate; the verdict rests on the supplied evidence "
                   "and has not been re-observed."
            ),
            evidence_ids=list(result.evidence_ids),
            metadata=meta,
        )
