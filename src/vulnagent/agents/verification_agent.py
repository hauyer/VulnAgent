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

from vulnagent.agents.base import BaseAgent
from vulnagent.contracts import AgentMessage, AgentMessageType, AgentResult, AnalysisContext, Evidence, EvidenceType, ModuleExecutionError, Task, VerificationContext, VerificationResult, VulnerabilityCandidate, VulnerabilityVerifier
from vulnagent.prompts import role_instructions
from vulnagent.utils.ids import new_evidence_id, new_message_id


def _has_reliable_location(finding: VulnerabilityCandidate) -> bool:
    """A location is merge-reliable only when it carries an actual locator."""
    location = finding.location
    return location is not None and bool(
        location.file_path or location.binary_address or location.module_name
    )


def canonicalize_candidates(
    findings: list[VulnerabilityCandidate],
) -> tuple[list[VulnerabilityCandidate], int]:
    """Merge exact duplicates into canonical candidates.

    Rules:
      * Only candidates sharing ``(target_id, vulnerability_type)`` **and** a
        reliable location are treated as the same finding.
      * A candidate without a reliable location is never collapsed through a
        bare ``None`` key -- each stays independent.
      * The first candidate of a group stays canonical; evidence ids are fused
        (sorted union) and merged-away ids are recorded in
        ``metadata["duplicate_ids"]`` so nothing is silently dropped.

    Returns ``(canonical_findings, merged_count)``.  Input is treated as deep
    copies by the caller; only canonical copies are mutated for the merge.
    """
    canonicals: dict[tuple[str, str, str], VulnerabilityCandidate] = {}
    merged_count = 0
    for finding in findings:
        if _has_reliable_location(finding):
            key = (finding.target_id, finding.vulnerability_type, str(finding.location))
        else:
            # No reliable location -> never merge with others.
            key = (finding.target_id, finding.vulnerability_type, finding.vulnerability_id)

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

    def __init__(self, verifier: VulnerabilityVerifier) -> None:
        self.verifier = verifier

    async def run(self, task: Task, context: AnalysisContext) -> AgentResult:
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

        verification_context = VerificationContext(task_id=task.task_id, evidence=context.evidence)
        verifications = [
            (await self.verifier.verify(finding, verification_context)).model_copy(deep=True)
            for finding in findings
        ]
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
                },
                reliability=0.5,
                created_by=self.name,
            )
            finding.evidence_ids.append(item.evidence_id)
            evidence.append(item)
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
        return AgentResult(agent_name=self.name, messages=[message], findings=findings, evidence=evidence, verifications=verifications)
