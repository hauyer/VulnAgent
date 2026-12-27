"""Independent structural reviewer agent."""

from __future__ import annotations

from dataclasses import dataclass

from vulnagent.agents.base import BaseAgent
from vulnagent.contracts import AgentMessage, AgentMessageType, AgentResult, AnalysisContext, Task
from vulnagent.prompts import role_instructions
from vulnagent.utils.ids import new_message_id
from vulnagent.utils.evidence_reliability_audit import audit_task_evidence_reliability
from vulnagent.utils.collaboration import (
    QUALITY_ACTION_DOCUMENT_LIMITATION,
    QUALITY_ACTION_REFRESH_EVIDENCE,
    QUALITY_ADVICE_SCHEMA,
    QUALITY_EVENT_PROPOSAL,
    quality_advice_id,
    review_identity,
)

__all__ = ["ReviewerAgent", "ReviewIssue", "REVIEW_ISSUE_CODES", "REVIEW_SCHEMA"]

REVIEW_SCHEMA = "review/2"

#: Stable issue codes. Downstream consumers key on the code, never on the
#: message text (the text is for humans and may be reworded).
EVIDENCE_MISSING = "EVIDENCE_MISSING"
EVIDENCE_FOREIGN_TASK = "EVIDENCE_FOREIGN_TASK"
FINDING_DUPLICATED = "FINDING_DUPLICATED"
FINDING_IDENTITY_MISMATCH = "FINDING_IDENTITY_MISMATCH"
VERDICT_MISSING = "VERDICT_MISSING"
VERDICT_STATUS_MISMATCH = "VERDICT_STATUS_MISMATCH"
VERDICT_EVIDENCE_MISSING = "VERDICT_EVIDENCE_MISSING"
REVIEW_STALE = "REVIEW_STALE"
ROOT_CAUSE_SHARED = "ROOT_CAUSE_SHARED"
SEVERITY_UNAVAILABLE = "SEVERITY_UNAVAILABLE"
REVIEW_ISSUE_CODES = frozenset({
    EVIDENCE_MISSING, EVIDENCE_FOREIGN_TASK, FINDING_DUPLICATED,
    FINDING_IDENTITY_MISMATCH, VERDICT_MISSING, VERDICT_STATUS_MISMATCH,
    VERDICT_EVIDENCE_MISSING, REVIEW_STALE, ROOT_CAUSE_SHARED, SEVERITY_UNAVAILABLE,
})

BLOCKING = "blocking"
ADVISORY = "advisory"


def _quality_action(code: str) -> str:
    """Map an advisory observation to one bounded quality action."""
    if code == REVIEW_STALE:
        return QUALITY_ACTION_REFRESH_EVIDENCE
    return QUALITY_ACTION_DOCUMENT_LIMITATION


@dataclass(frozen=True, slots=True)
class ReviewIssue:
    """One machine-readable consistency issue found by the reviewer."""

    code: str
    severity: str
    subject_type: str
    subject_id: str
    message: str
    evidence_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.code not in REVIEW_ISSUE_CODES:
            raise ValueError(f"unknown review issue code: {self.code}")
        if self.severity not in (BLOCKING, ADVISORY):
            raise ValueError(f"unknown review issue severity: {self.severity}")

    def as_dict(self) -> dict[str, object]:
        return {
            "code": self.code,
            "severity": self.severity,
            "subject_type": self.subject_type,
            "subject_id": self.subject_id,
            "message": self.message,
            "evidence_ids": list(self.evidence_ids),
        }


class ReviewerAgent(BaseAgent):
    """Review verification consistency without changing finding status."""

    name = "reviewer"
    instructions = role_instructions("reviewer")

    async def run(self, task: Task, context: AnalysisContext) -> AgentResult:
        evidence_ids = {item.evidence_id for item in context.evidence if item.task_id == task.task_id}
        verification_by_id = {item.vulnerability_id: item for item in context.verifications}
        issues: list[ReviewIssue] = []

        def blocking(code: str, subject_type: str, subject_id: str, message: str,
                     refs: tuple[str, ...] = ()) -> None:
            issues.append(ReviewIssue(code, BLOCKING, subject_type, subject_id, message, refs))

        def advisory(code: str, subject_type: str, subject_id: str, message: str,
                     refs: tuple[str, ...] = ()) -> None:
            issues.append(ReviewIssue(code, ADVISORY, subject_type, subject_id, message, refs))

        if len(evidence_ids) != len(context.evidence):
            blocking(EVIDENCE_FOREIGN_TASK, "evidence", "", "duplicate or foreign evidence")
        # R7: non-blocking consistency observations. The reviewer never changes
        # finding status and must not fail an otherwise evidence/verification
        # consistent review over report-enrichment signals (structured severity,
        # root-cause grouping). Those are surfaced as advisory issues for the
        # report/operator; only the hard structural gates below are blocking.
        seen: set[str] = set()
        # R7: track root-cause dedup keys so repeated runs / multi-input
        # observations of the SAME defect are flagged (the reviewer never sets
        # status -- it only reports consistency).
        root_cause_seen: dict[str, str] = {}
        for finding in context.findings:
            fid = finding.vulnerability_id
            if fid in seen:
                blocking(FINDING_DUPLICATED, "finding", fid, f"duplicate finding: {fid}")
            seen.add(fid)
            if finding.task_id != task.task_id or finding.target_id != task.target.target_id:
                blocking(FINDING_IDENTITY_MISMATCH, "finding", fid,
                         f"finding identity mismatch: {fid}")
            if not finding.evidence_ids or not set(finding.evidence_ids).issubset(evidence_ids):
                blocking(EVIDENCE_MISSING, "finding", fid, f"missing evidence: {fid}",
                         tuple(finding.evidence_ids))
            verification = verification_by_id.get(fid)
            if verification is None:
                blocking(VERDICT_MISSING, "finding", fid, f"missing verification: {fid}")
            elif verification.status is not finding.status:
                blocking(VERDICT_STATUS_MISMATCH, "verification", fid,
                         f"status mismatch: {fid}")
            if verification is not None:
                if verification.task_id != task.task_id:
                    # A verdict recorded under another task cannot stand in for
                    # this finding's verdict; treat it as absent, not as a match.
                    blocking(VERDICT_MISSING, "verification", fid,
                             f"verification identity mismatch: {fid}")
                if not set(verification.evidence_ids).issubset(evidence_ids):
                    blocking(VERDICT_EVIDENCE_MISSING, "verification", fid,
                             f"missing verification evidence: {fid}",
                             tuple(verification.evidence_ids))
            if not 0.0 <= finding.confidence <= 1.0:
                blocking(FINDING_IDENTITY_MISMATCH, "finding", fid,
                         f"invalid confidence: {fid}")
            if not finding.title or not finding.description or not finding.source_agent:
                blocking(FINDING_IDENTITY_MISMATCH, "finding", fid,
                         f"missing required field: {fid}")
            # R7: severity must be evidence-based; a finding without the sealed
            # assessment did not go through the structured grading boundary. This
            # is a report-completeness advisory, not a hard review gate.
            if not isinstance(finding.metadata.get("severity_assessment"), dict):
                advisory(SEVERITY_UNAVAILABLE, "finding", fid,
                         f"severity not evidence-assessed: {fid}")
            rci = finding.metadata.get("root_cause_identity")
            if isinstance(rci, dict):
                key = rci.get("dedup_key", "")
                if key:
                    prior = root_cause_seen.get(key)
                    if prior and prior != fid:
                        advisory(
                            ROOT_CAUSE_SHARED, "finding", fid,
                            f"shared root cause {key!r}: {fid} "
                            f"shares a root-cause identity with {prior}",
                        )
                    else:
                        root_cause_seen[key] = fid

        # A previously recorded review that no longer matches the current inputs
        # is stale; report it instead of letting the old verdict stand silently.
        current_identity = review_identity(context)
        for message in context.messages:
            if not (message.message_type is AgentMessageType.REVIEW_RESULT
                    and message.sender == self.name
                    and message.task_id == task.task_id):
                continue
            prior = message.payload.get("review_identity")
            if isinstance(prior, str) and prior and prior != current_identity:
                advisory(REVIEW_STALE, "review", str(message.message_id),
                         "earlier review no longer matches the current inputs")

        notes = [issue.message for issue in issues if issue.severity == BLOCKING]
        advisory_notes = [issue.message for issue in issues if issue.severity == ADVISORY]
        message_id = new_message_id()
        run_id = ""
        execution = context.metadata.get("task_execution")
        if isinstance(execution, dict):
            run_id = str(execution.get("run_id") or "")
        proposals = []
        for issue in issues:
            if issue.severity != ADVISORY:
                continue
            action = _quality_action(issue.code)
            subject_id = f"{issue.code}:{issue.subject_type}:{issue.subject_id}"
            proposals.append({
                "schema": QUALITY_ADVICE_SCHEMA,
                "event_id": f"{quality_advice_id(task.task_id, action, subject_id, issue.evidence_ids)}:proposal",
                "event": QUALITY_EVENT_PROPOSAL,
                "id": quality_advice_id(
                    task.task_id, action, subject_id, issue.evidence_ids),
                "task_id": task.task_id,
                "run_id": run_id,
                "source_message_id": message_id,
                "action": action,
                "subject_id": subject_id,
                "evidence_ids": list(issue.evidence_ids),
            })
        reliability_audit = audit_task_evidence_reliability(
            task=task,
            findings=context.findings,
            evidence=context.evidence,
            verifications=context.verifications,
        )
        message = AgentMessage(
            message_id=message_id,
            task_id=task.task_id,
            sender=self.name,
            receiver="report",
            message_type=AgentMessageType.REVIEW_RESULT,
            payload={
                "review_schema": REVIEW_SCHEMA,
                "review_identity": current_identity,
                "reviewed": len(context.findings),
                "review_passed": not notes,
                "review_notes": notes,
                "advisory_notes": advisory_notes,
                "quality_advice_proposals": proposals,
                "issues": [issue.as_dict() for issue in issues],
                "blocking_count": len(notes),
                "advisory_count": len(advisory_notes),
                "evidence_reliability_audit": reliability_audit,
            },
            evidence_ids=sorted(evidence_ids),
        )
        return AgentResult(agent_name=self.name, messages=[message])
