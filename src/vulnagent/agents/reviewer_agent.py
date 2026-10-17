"""Independent structural reviewer agent."""

from vulnagent.agents.base import BaseAgent
from vulnagent.contracts import AgentMessage, AgentMessageType, AgentResult, AnalysisContext, Task
from vulnagent.prompts import role_instructions
from vulnagent.utils.ids import new_message_id


class ReviewerAgent(BaseAgent):
    """Review verification consistency without changing finding status."""

    name = "reviewer"
    instructions = role_instructions("reviewer")

    async def run(self, task: Task, context: AnalysisContext) -> AgentResult:
        evidence_ids = {item.evidence_id for item in context.evidence}
        verification_by_id = {item.vulnerability_id: item for item in context.verifications}
        notes: list[str] = []
        # R7: non-blocking consistency observations. The reviewer never changes
        # finding status and must not fail an otherwise evidence/verification
        # consistent review over report-enrichment signals (structured severity,
        # root-cause grouping). Those are surfaced as advisory notes for the
        # report/operator; only the hard structural gates below flip review_passed.
        advisory: list[str] = []
        seen: set[str] = set()
        # R7: track root-cause dedup keys so repeated runs / multi-input
        # observations of the SAME defect are flagged (the reviewer never sets
        # status -- it only reports consistency).
        root_cause_seen: dict[str, str] = {}
        for finding in context.findings:
            if finding.vulnerability_id in seen:
                notes.append(f"duplicate finding: {finding.vulnerability_id}")
            seen.add(finding.vulnerability_id)
            if not finding.evidence_ids or not set(finding.evidence_ids).intersection(evidence_ids):
                notes.append(f"missing evidence: {finding.vulnerability_id}")
            verification = verification_by_id.get(finding.vulnerability_id)
            if verification is None:
                notes.append(f"missing verification: {finding.vulnerability_id}")
            elif verification.status is not finding.status:
                notes.append(f"status mismatch: {finding.vulnerability_id}")
            if not 0.0 <= finding.confidence <= 1.0:
                notes.append(f"invalid confidence: {finding.vulnerability_id}")
            if not finding.title or not finding.description or not finding.source_agent:
                notes.append(f"missing required field: {finding.vulnerability_id}")
            # R7: severity must be evidence-based; a finding without the sealed
            # assessment did not go through the structured grading boundary. This
            # is a report-completeness advisory, not a hard review gate.
            if not isinstance(finding.metadata.get("severity_assessment"), dict):
                advisory.append(f"severity not evidence-assessed: {finding.vulnerability_id}")
            rci = finding.metadata.get("root_cause_identity")
            if isinstance(rci, dict):
                key = rci.get("dedup_key", "")
                if key:
                    prior = root_cause_seen.get(key)
                    if prior and prior != finding.vulnerability_id:
                        advisory.append(
                            f"shared root cause {key!r}: {finding.vulnerability_id} "
                            f"shares a root-cause identity with {prior}"
                        )
                    else:
                        root_cause_seen[key] = finding.vulnerability_id
        message = AgentMessage(
            message_id=new_message_id(),
            task_id=task.task_id,
            sender=self.name,
            receiver="report",
            message_type=AgentMessageType.REVIEW_RESULT,
            payload={
                "reviewed": len(context.findings),
                "review_passed": not notes,
                "review_notes": notes,
                "advisory_notes": advisory,
            },
            evidence_ids=sorted(evidence_ids),
        )
        return AgentResult(agent_name=self.name, messages=[message])
