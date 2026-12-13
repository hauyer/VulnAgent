"""Independent verification agent (P7).

Single-source canonicalization: duplicate candidates are merged into a canonical
candidate with fused evidence and traceable ``metadata["duplicate_ids"]``, never
silently deleted.  Each canonical candidate is then handed to the injected
``VulnerabilityVerifier`` for an independent verdict, and every verdict is
recorded as its own ``VERIFICATION_RESULT`` Evidence for traceability.

Note on architecture: the agent must not import the capability packages
(architecture guard), so the canonicalization logic lives here as the single
source of truth.

Section 4-A: the discovery side already attaches the immutable ReplayJob onto
``candidate.metadata["replay_context"]`` (see
``verification/replay_job_builder.py``), so the agent looks nothing up in a
registry -- the gated verifier reads the replay context straight off the
candidate.  The verdict Evidence additionally records the independent replay
run id and the raw replay log path, so a report can walk from the verdict back
to the independent run's original output.
"""

import json
import logging
from pathlib import Path
from uuid import uuid4
from datetime import datetime, timezone
from typing import Any

from vulnagent.agents.base import BaseAgent
from vulnagent.utils.patch_review import execution_binding_matches, patch_review
from vulnagent.agents.static_lead_gate import (
    assess_static_lead,
    blocked_verification_result,
)
from vulnagent.contracts import AgentMessage, AgentMessageType, AgentResult, AnalysisContext, Evidence, EvidenceType, ModuleExecutionError, Task, VerificationContext, VerificationResult, VulnerabilityCandidate, VulnerabilityStatus, VulnerabilityVerifier
from vulnagent.contracts.patch_verification import (
    PATCH_VERIFICATION_ENABLE_KEY,
    PatchVerificationRequest,
)

logger = logging.getLogger(__name__)
from vulnagent.prompts import role_instructions
from vulnagent.utils.ids import new_evidence_id, new_message_id
from vulnagent.utils.task_progress import (
    persist_task_progress,
    task_progress_recorder_bound,
)
from vulnagent.utils.task_budget import remaining_task_deadline_ms
from vulnagent.agent_runtime.verification_recovery import (
    create_verification_agent_result_checkpoint,
)


def _has_reliable_location(finding: VulnerabilityCandidate) -> bool:
    """A location is merge-reliable only when it carries an actual locator."""
    location = finding.location
    return location is not None and bool(
        location.file_path or location.binary_address or location.module_name
    )


def _canonical_root_cause(finding: VulnerabilityCandidate) -> str | None:
    """Return an explicit, stable root-cause identity when one is available.

    Location alone is not a root cause: a read and a write can occur on the
    same source line, and separate faults can share one stack frame. Before
    verification, retain candidates independently unless discovery supplied a
    machine-readable root-cause identity.
    """
    metadata = finding.metadata or {}
    identity = metadata.get("root_cause_identity")
    if isinstance(identity, dict) and identity:
        try:
            return "identity:" + json.dumps(
                identity, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
            )
        except (TypeError, ValueError):
            return None
    root_cause_key = metadata.get("root_cause_key")
    if isinstance(root_cause_key, str) and root_cause_key.strip() \
            and root_cause_key.strip().lower() != "unattributed":
        return "key:" + root_cause_key.strip()
    return None


def canonicalize_candidates(
    findings: list[VulnerabilityCandidate],
) -> tuple[list[VulnerabilityCandidate], int]:
    """Merge candidates only when their root-cause identity is explicit.

    Rules:
      * Location and type must match, and both candidates must carry the same
        explicit root-cause identity/key. A shared location alone is never
        sufficient to merge different mechanisms.
      * A candidate without a reliable location is never collapsed through a
        bare ``None`` key -- each stays independent.
      * The first candidate of a group stays canonical; evidence ids are fused
        (sorted union) and merged-away ids are recorded in
        ``metadata["duplicate_ids"]`` so nothing is silently dropped.

    Returns ``(canonical_findings, merged_count)``.  Input is treated as deep
    copies by the caller; only canonical copies are mutated for the merge.
    """
    canonicals: dict[tuple[str, ...], VulnerabilityCandidate] = {}
    merged_count = 0
    for finding in findings:
        cause = _canonical_root_cause(finding)
        if _has_reliable_location(finding) and cause is not None:
            key = (
                finding.target_id,
                finding.vulnerability_type,
                str(finding.location),
                (finding.cwe_id or "").strip().upper(),
                cause,
            )
        else:
            # Missing location or root-cause identity: preserve the candidate
            # for its own independent verification instead of guessing.
            key = (
                finding.target_id, finding.vulnerability_type,
                finding.vulnerability_id,
            )

        existing = canonicals.get(key)
        if existing is None:
            canonicals[key] = finding
            continue
        if finding.vulnerability_id == existing.vulnerability_id:
            # The exact same candidate reported twice; count it but keep one copy.
            merged_count += 1
            continue

        # Duplicate with a distinct id: fuse its evidence into the canonical.
        existing.evidence_ids = sorted(set(existing.evidence_ids) | set(finding.evidence_ids))
        duplicate_ids = set(existing.metadata.get("duplicate_ids", []))
        duplicate_ids.add(finding.vulnerability_id)
        existing.metadata["duplicate_ids"] = sorted(duplicate_ids)
        replay_context = (finding.metadata or {}).get("replay_context")
        existing_replay = (existing.metadata or {}).get("replay_context")
        if replay_context and replay_context != existing_replay:
            related = list(existing.metadata.get("duplicate_replay_contexts", []))
            entry = {
                "candidate_id": finding.vulnerability_id,
                "replay_context": replay_context,
            }
            if entry not in related:
                related.append(entry)
            existing.metadata["duplicate_replay_contexts"] = related
        merged_count += 1

    return list(canonicals.values()), merged_count


def _collect_generated_evidence(
    task: Task,
    findings: list[VulnerabilityCandidate],
    verifications: list[VerificationResult],
    existing_evidence: list[Evidence],
) -> list[Evidence]:
    """Validate verifier-produced Evidence DTOs before publishing any result.

    A replay-backed verifier keeps the replay metadata under ``replay_metadata``;
    accepting that existing envelope avoids importing its concrete implementation.
    Conflicting identities fail the whole stage before the input context changes.
    """
    known = {item.evidence_id: item for item in existing_evidence}
    generated: list[Evidence] = []
    for finding, verdict in zip(findings, verifications):
        if (
            finding.task_id != task.task_id
            or verdict.task_id != task.task_id
            or verdict.vulnerability_id != finding.vulnerability_id
        ):
            raise ModuleExecutionError("Verification result task/candidate identity mismatch")
        referenced_ids = set(verdict.evidence_ids)
        record = verdict.metadata.get("verification_record")
        if isinstance(record, dict):
            referenced_ids.update(record.get("verification_evidence_ids") or [])
        envelopes = [verdict.metadata]
        replay_metadata = verdict.metadata.get("replay_metadata")
        if isinstance(replay_metadata, dict):
            envelopes.append(replay_metadata)
        candidate_generated_ids: list[str] = []
        for envelope in envelopes:
            payload = envelope.get("generated_evidence", [])
            if not isinstance(payload, list):
                raise ModuleExecutionError("Verifier generated_evidence must be a list")
            for raw in payload:
                try:
                    item = Evidence.model_validate(raw).model_copy(deep=True)
                except (TypeError, ValueError) as exc:
                    raise ModuleExecutionError("Invalid verifier-generated Evidence DTO") from exc
                if (
                    item.task_id != task.task_id
                    or not item.evidence_id.strip()
                    or item.evidence_id not in referenced_ids
                    or item.data.get("vulnerability_id", finding.vulnerability_id)
                    != finding.vulnerability_id
                ):
                    raise ModuleExecutionError("Verifier-generated evidence task/candidate/ID mismatch")
                previous = known.get(item.evidence_id)
                if previous is not None:
                    if previous.model_dump(exclude={"created_at"}) != item.model_dump(exclude={"created_at"}):
                        raise ModuleExecutionError(f"Conflicting verifier evidence ID: {item.evidence_id}")
                else:
                    known[item.evidence_id] = item
                    generated.append(item)
                candidate_generated_ids.append(item.evidence_id)
        # ReplayBackedVerifier may retain base-only evidence_ids on UNCERTAIN.
        # Publish the independently produced logs there as well as in the record.
        verdict.evidence_ids = list(dict.fromkeys([*verdict.evidence_ids, *candidate_generated_ids]))
    return generated


class VerificationAgent(BaseAgent):
    name = "verification"
    instructions = role_instructions("verification")

    def __init__(
        self,
        verifier: VulnerabilityVerifier,
        *,
        patch_verification: Any | None = None,
        patch_llm: Any | None = None,
    ) -> None:
        self.verifier = verifier
        # Public ``PatchVerificationPort`` injected by the composition root.
        # ``None`` keeps the pre-Stage-4 behaviour for embedders that build the
        # agent directly.
        self.patch_verification = patch_verification
        # Optional model used only by the bounded multi-round patch loop.  The
        # mock profile leaves this None, so no hidden paid call is possible.
        self.patch_llm = patch_llm

    @staticmethod
    def _initial_reserve_ms(context: AnalysisContext) -> int | None:
        """G3: read the discovery-side remaining verification budget handed on
        the shared context.  Returns ``None`` (unlimited) when no reserve was
        wired; malformed or negative values fail closed to 0 so a zero
        balance never launches a process or model."""
        raw = context.metadata.get("verification_reserve_ms")
        if raw is None:
            return None
        if type(raw) is not int or raw < 0:
            return 0
        reserve_ms = raw
        recovery = context.metadata.get("verification_budget_recovery")
        if recovery is None:
            return reserve_ms
        if (
            not isinstance(recovery, dict)
            or recovery.get("schema") != "verification-budget-recovery/1"
            or not isinstance(recovery.get("computed_at"), str)
        ):
            return 0
        recorded_reserve = recovery.get("recorded_reserve_ms")
        applied_reserve = recovery.get("applied_reserve_ms")
        if (
            type(recorded_reserve) is not int
            or recorded_reserve < 0
            or type(applied_reserve) is not int
            or applied_reserve < 0
            or applied_reserve > recorded_reserve
            or reserve_ms != applied_reserve
        ):
            return 0
        try:
            computed_at = datetime.fromisoformat(
                recovery["computed_at"].replace("Z", "+00:00"),
            )
        except ValueError:
            return 0
        if computed_at.utcoffset() is None:
            return 0
        current_time = datetime.now(timezone.utc)
        if computed_at > current_time:
            return 0
        elapsed_ms = int((current_time - computed_at).total_seconds() * 1000)
        return max(0, reserve_ms - elapsed_ms)

    def _patch_request(
        self,
        task: Task,
        finding: VulnerabilityCandidate,
        *,
        require_binding: bool = False,
    ) -> PatchVerificationRequest | None:
        """Build the opt-in patch request from task metadata.

        The discovery side has no business knowing container paths, so every
        input (image, fuzzer, PoC, corpus, crash log, root cause) travels on
        ``task.metadata["patch_verification"]``.  Missing required keys mean the
        port cannot run: return ``None`` and leave the confirmed finding alone
        instead of guessing a target.
        """
        if self.patch_verification is None:
            return None
        if task.metadata.get(PATCH_VERIFICATION_ENABLE_KEY) is not True:
            return None
        raw = task.metadata.get("patch_verification")
        if not isinstance(raw, dict):
            return None
        if "by_candidate" in raw:
            mapping = raw.get("by_candidate")
            raw = mapping.get(finding.vulnerability_id) if isinstance(mapping, dict) else None
            if not isinstance(raw, dict):
                finding.metadata["patch_verification_error"] = "missing_candidate_binding"
                return None
        elif require_binding and raw.get("candidate_id") != finding.vulnerability_id:
            finding.metadata["patch_verification_error"] = "ambiguous_candidate_binding"
            return None
        if raw.get("candidate_id", finding.vulnerability_id) != finding.vulnerability_id:
            finding.metadata["patch_verification_error"] = "wrong_candidate_binding"
            return None
        required = ("project", "image", "fuzzer", "poc_path", "out_dir")
        if any(not str(raw.get(key) or "").strip() for key in required):
            logger.warning(
                "patch verification requested but metadata is incomplete: %s",
                finding.vulnerability_id,
            )
            return None
        return PatchVerificationRequest(
            candidate_id=finding.vulnerability_id,
            project=str(raw["project"]),
            image=str(raw["image"]),
            fuzzer=str(raw["fuzzer"]),
            poc_path=str(raw["poc_path"]),
            out_dir=str(Path(str(raw["out_dir"])) / uuid4().hex),
            corpus_dir=str(raw.get("corpus_dir") or ""),
            crash_log=str(raw.get("crash_log") or ""),
            crash_frame=str(raw.get("crash_frame") or ""),
            root_cause=str(raw.get("root_cause") or ""),
            patch_text=str(raw.get("patch_text") or ""),
            max_rounds=int(raw.get("max_rounds") or 1),
            source_context=str(raw.get("source_context") or ""),
        )

    async def _run_patch_verification(
        self,
        task: Task,
        finding: VulnerabilityCandidate,
        context: AnalysisContext,
        verdict: VerificationResult,
    ) -> Evidence | None:
        """Run the injected ``PatchVerificationPort`` for one confirmed finding.

        Contract: only a *confirmed* candidate is eligible, the task must opt in,
        and a failed patch run never rewrites the vulnerability status -- the
        produced certificate is attached as evidence with ``fix_validated``
        carrying the real, possibly false, outcome.
        """
        if finding.status != VulnerabilityStatus.CONFIRMED:
            return None
        request = self._patch_request(task, finding, require_binding=len(context.findings) > 1)
        if request is None:
            return None
        try:
            outcome = await self.patch_verification.verify_and_patch(
                request,
                context=context,
                llm=self.patch_llm,
            )
        except ModuleExecutionError:
            raise
        except Exception as exc:  # noqa: BLE001 - a patch failure is not a verdict
            logger.warning(
                "patch verification failed for %s: %s",
                finding.vulnerability_id,
                exc,
            )
            finding.metadata["patch_verification_error"] = type(exc).__name__
            return None
        payload = outcome.as_dict()
        if (payload.get("candidate_id") != finding.vulnerability_id
                or not execution_binding_matches(verdict.metadata, payload, task.task_id, finding.vulnerability_id)):
            finding.metadata["patch_verification_error"] = "foreign_patch_result"
            return None
        status, reasons = patch_review(payload)
        if status != "verified":
            payload["verified"] = payload["fix_validated"] = False
            payload["reasons"] = list(dict.fromkeys([*payload["reasons"], *reasons]))
        payload["finding_id"] = finding.vulnerability_id
        finding.metadata["patch_certificate"] = payload
        evidence = Evidence(
            evidence_id=new_evidence_id(),
            task_id=task.task_id,
            evidence_type=EvidenceType.VERIFICATION_RESULT,
            source=f"patch_verification:{request.candidate_id}",
            description=(
                "Patch verification certificate (fix_validated="
                f"{payload.get('fix_validated')}, verified={payload.get('verified')})"
            ),
            artifact_path=payload.get("certificate_path") or None,
            data={
                "kind": "patch_certificate",
                "vulnerability_id": finding.vulnerability_id,
                "status": finding.status.value,
                "patch_certificate": payload,
            },
            reliability=0.8 if payload.get("verified") else 0.5,
            created_by=self.name,
        )
        finding.evidence_ids = list(dict.fromkeys([*finding.evidence_ids, evidence.evidence_id]))
        context.metadata.setdefault("patch_certificate_ids", []).append(
            finding.vulnerability_id
        )
        return evidence

    async def run(self, task: Task, context: AnalysisContext) -> AgentResult:
        input_findings_snapshot = [
            item.model_copy(deep=True) for item in context.findings
        ]
        input_evidence_snapshot = [
            item.model_copy(deep=True) for item in context.evidence
        ]
        # Work on deep copies so the original discovery candidates are never mutated.
        findings = [item.model_copy(deep=True) for item in context.findings]
        contextual_evidence: dict[str, list[str]] = {}
        for item in context.evidence:
            finding_id = item.data.get("finding_id") or item.data.get("vulnerability_id")
            if isinstance(finding_id, str):
                contextual_evidence.setdefault(finding_id, []).append(item.evidence_id)
        for finding in findings:
            finding.evidence_ids = sorted(
                set(finding.evidence_ids)
                | set(contextual_evidence.get(finding.vulnerability_id, []))
            )
        # Canonicalization is part of the verification boundary: exact duplicates
        # are merged (evidence fused, ids traced) before an independent verdict.
        findings, merged_count = canonicalize_candidates(findings)
        evidence_by_id = {
            item.evidence_id: item for item in context.evidence
        }

        # G3: the formal task hands the discovery-side remaining budget to the
        # independent verifier as a reserve.  It is a snapshot (ms), not a
        # second mutable budget.  MULTIPLE CANDIDATES SHARE ONE POOL: each
        # verify() draws from the same balance, and the settled remainder is
        # read back from the verifier before the next candidate.  No reserve
        # wired -> unlimited (legacy).  A reserve of 0 keeps a candidate
        # CANDIDATE/deferred rather than launching processes or models.
        pool_ms = self._initial_reserve_ms(context)
        deadline_ms, deadline_problem = remaining_task_deadline_ms(
            context.metadata.get("task_execution"),
        )
        if deadline_problem:
            deadline_ms = 0
        if deadline_ms is not None:
            pool_ms = deadline_ms if pool_ms is None else min(pool_ms, deadline_ms)
        verifications: list[VerificationResult] = []
        for finding in findings:
            readiness = assess_static_lead(
                finding, evidence_by_id, context.metadata,
            )
            if readiness.applicable and not readiness.ready:
                # R4: a static lead without a concrete file/line and a testable
                # input surface stays UNVERIFIED.  It never reaches the verifier,
                # so no model review or static corroboration can promote it.
                verifications.append(
                    blocked_verification_result(finding, readiness)
                )
                continue
            deadline_ms, deadline_problem = remaining_task_deadline_ms(
                context.metadata.get("task_execution"),
            )
            if deadline_problem:
                deadline_ms = 0
            if deadline_ms is not None:
                pool_ms = deadline_ms if pool_ms is None else min(pool_ms, deadline_ms)
            metadata = {}
            if pool_ms is not None:
                metadata["verification_reserve_ms"] = max(0, pool_ms)
            if pool_ms == 0:
                verification = VerificationResult(
                    vulnerability_id=finding.vulnerability_id,
                    task_id=task.task_id,
                    status=VulnerabilityStatus.UNCERTAIN,
                    confidence=finding.confidence,
                    rationale=(
                        "Independent verification deferred because the Task "
                        "deadline or verification reserve is exhausted."
                    ),
                    evidence_ids=[],
                    metadata={
                        "verification_budget_remaining_ms": 0,
                        "verification_deferred": True,
                        "reason": "task_budget_exhausted",
                    },
                )
            else:
                verification_context = VerificationContext(
                    task_id=task.task_id,
                    evidence=context.evidence,
                    metadata=metadata,
                )
                verification = (await self.verifier.verify(
                    finding, verification_context,
                )).model_copy(deep=True)
            # G3: a budget-deferred verifier result (CANDIDATE) cannot leave the
            # verification boundary as CANDIDATE -- the verification route is only
            # authorized to project confirmed/rejected/uncertain.  The candidate
            # stays UNCERTAIN (cannot be confirmed, not rejected); the deferral
            # reason is preserved on the rationale/metadata.
            if verification.status is VulnerabilityStatus.CANDIDATE:
                verification = verification.model_copy(
            update={
                "status": VulnerabilityStatus.UNCERTAIN,
                "rationale": (
                    verification.rationale
                    or "independent verification deferred: budget not available"
                ),
            })
            verifications.append(verification)
            # Draw down the shared pool from this candidate's structured
            # settlement. Adapter instances may serve concurrent Tasks, so a
            # mutable ``last_*`` property is not a safe cross-layer contract.
            settled = verification.metadata.get(
                "verification_budget_remaining_ms")
            if pool_ms is not None:
                if settled is None:
                    # A finite reserve with no settlement is ambiguous: fail
                    # closed so an unmetered adapter cannot launch the next
                    # candidate using the same balance again.
                    pool_ms = 0
                else:
                    try:
                        pool_ms = max(0, int(settled))
                    except (TypeError, ValueError):
                        pool_ms = 0
        statuses = {item.vulnerability_id: item.status for item in verifications}
        evidence = _collect_generated_evidence(task, findings, verifications, context.evidence)
        # Evidence-first: every verified finding receives its own VERIFICATION_RESULT
        # evidence so a verdict can be traced back to its rationale and inputs.
        for finding, verdict in zip(findings, verifications):
            finding.status = statuses[finding.vulnerability_id]
            # R7: propagate the evidence-based severity assessment and the
            # multi-dimensional root-cause identity sealed by the verification
            # boundary onto the candidate metadata, so the report projects ONE
            # auditable conclusion instead of re-grading from title/CWE.  This
            # never changes the public vulnerability status (set above from the
            # independent verdict only).
            sev_assessment = verdict.metadata.get("severity_assessment")
            if isinstance(sev_assessment, dict):
                finding.metadata["severity_assessment"] = dict(sev_assessment)
            root_cause = verdict.metadata.get("root_cause_identity")
            if isinstance(root_cause, dict):
                finding.metadata["root_cause_identity"] = dict(root_cause)
            crash_lifecycle = verdict.metadata.get("crash_lifecycle")
            replay_metadata = verdict.metadata.get("replay_metadata")
            if (
                not isinstance(crash_lifecycle, dict)
                and isinstance(replay_metadata, dict)
            ):
                crash_lifecycle = replay_metadata.get("crash_lifecycle")
            if isinstance(crash_lifecycle, dict):
                finding.metadata["crash_lifecycle"] = dict(crash_lifecycle)
                stages = crash_lifecycle.get("stages")
                handoff = stages.get("handoff") if isinstance(stages, dict) else None
            else:
                handoff = None
            # Section 4-A: record the independent replay run id and the raw
            # replay log path inside this evidence so a report walks from the
            # verdict back to the independent run's original output.
            replay_meta = verdict.metadata.get("replay")
            replay_output_path = (
                replay_meta.get("replay_output_path", "")
                if isinstance(replay_meta, dict)
                else ""
            )
            item = Evidence(
                evidence_id=new_evidence_id(),
                task_id=task.task_id,
                evidence_type=EvidenceType.VERIFICATION_RESULT,
                source=self.name,
                description=f"Independent verification verdict: {verdict.status.value}.",
                data={
                    "vulnerability_id": verdict.vulnerability_id,
                    "status": verdict.status.value,
                    "confidence": verdict.confidence,
                    "rationale": verdict.rationale,
                    "verification_deferred": (
                        verdict.metadata.get("verification_deferred") is True
                    ),
                    "verification_deferred_reason": (
                        str(verdict.metadata.get("reason") or "task_budget_exhausted")
                        if verdict.metadata.get("verification_deferred") is True
                        else None
                    ),
                    "referenced_evidence_ids": verdict.evidence_ids,
                    "duplicate_ids": finding.metadata.get("duplicate_ids", []),
                    "independent_run_id": verdict.metadata.get("independent_run_id", ""),
                    "replay_output_path": replay_output_path or "",
                    # R7: carry the evidence-based grade on the verdict evidence so
                    # the projection can trace it back to the independent run.
                    "severity_grade": (
                        sev_assessment.get("grade")
                        if isinstance(sev_assessment, dict)
                        else None
                    ),
                    "crash_lifecycle_handoff": (
                        dict(handoff) if isinstance(handoff, dict) else None
                    ),
                },
                reliability=0.5,
                created_by=self.name,
            )
            finding.evidence_ids.append(item.evidence_id)
            evidence.append(item)
            # Stage 4.1: the opt-in patch loop runs only for candidates the
            # independent verdict just CONFIRMED, and only when injected.  Its
            # evidence is additive: a failed patch keeps the CONFIRMED status
            # and records fix_validated=False.
            patch_evidence = await self._run_patch_verification(task, finding, context, verdict)
            if patch_evidence is not None:
                evidence.append(patch_evidence)
        request_additional = any(item.metadata.get("request_additional_analysis", False) for item in verifications)
        message = AgentMessage(
            message_id=new_message_id(),
            task_id=task.task_id,
            sender=self.name,
            receiver="reviewer",
            message_type=AgentMessageType.VERIFICATION_RESULT,
            payload={
                "statuses": {item.vulnerability_id: item.status.value for item in findings},
                "request_additional_analysis": request_additional,
                "merged": merged_count,
            },
            evidence_ids=[item.evidence_id for item in evidence],
        )
        agent_result = AgentResult(
            agent_name=self.name,
            messages=[message],
            findings=findings,
            evidence=evidence,
            verifications=verifications,
        )
        if task_progress_recorder_bound():
            # Seal Evidence before the bounded receipt. A process interruption
            # after this point can continue routing the completed verdicts
            # without repeating an independent replay or model call.
            for item in agent_result.evidence:
                prior = next(
                    (saved for saved in context.evidence
                     if saved.evidence_id == item.evidence_id),
                    None,
                )
                if prior is None:
                    persist_task_progress(item)
                elif prior.model_dump(exclude={"created_at"}) != item.model_dump(
                    exclude={"created_at"},
                ):
                    raise ModuleExecutionError(
                        "Verification result Evidence conflicts with its durable Task record"
                    )
            request = next(
                (
                    item for item in reversed(context.messages)
                    if (
                        item.task_id == task.task_id
                        and item.sender == "supervisor"
                        and item.receiver == self.name
                        and item.message_type is AgentMessageType.REQUEST_VERIFICATION
                    )
                ),
                None,
            )
            execution = context.metadata.get("task_execution")
            run_id = execution.get("run_id") if isinstance(execution, dict) else None
            if request is not None and isinstance(run_id, str):
                receipt = create_verification_agent_result_checkpoint(
                    agent_result,
                    target_id=task.target.target_id,
                    run_id=run_id,
                    request_id=request.message_id,
                    input_findings=input_findings_snapshot,
                    input_evidence=input_evidence_snapshot,
                )
                persist_task_progress(receipt)
                agent_result.evidence.append(receipt)
        return agent_result
