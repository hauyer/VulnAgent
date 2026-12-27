"""Structured report agent using the injected report capability."""

from vulnagent.agents.base import BaseAgent
from vulnagent.contracts import AgentMessage, AgentMessageType, AgentResult, AnalysisContext, ReportGenerator, ReportRequest, Task
from vulnagent.prompts import role_instructions
from vulnagent.utils.ids import new_message_id
from vulnagent.utils.collaboration import (
    ADVISORY_ACCEPTED,
    QUALITY_ACTION_DOCUMENT_LIMITATION,
    QUALITY_ADVICE_SCHEMA,
    QUALITY_EVENT_OUTCOME,
    collaboration_summary,
    quality_advice_summary,
    record_quality_advice_events,
)


class ReportAgent(BaseAgent):
    name = "report"
    instructions = role_instructions("report")

    def __init__(self, generator: ReportGenerator) -> None:
        self.generator = generator

    async def run(self, task: Task, context: AnalysisContext) -> AgentResult:
        projected = context.model_copy(deep=True)
        message_id = new_message_id()
        outcomes = []
        quality = quality_advice_summary(
            projected.metadata.get("quality_advice_events")
        )
        if quality is not None:
            for record in quality["records"]:
                if (record.get("decision") != ADVISORY_ACCEPTED
                        or record.get("action") != QUALITY_ACTION_DOCUMENT_LIMITATION
                        or record.get("outcome") != "pending"):
                    continue
                outcomes.append({
                    "schema": QUALITY_ADVICE_SCHEMA,
                    "event_id": f"{record['id']}:outcome:{message_id}",
                    "event": QUALITY_EVENT_OUTCOME,
                    "id": record["id"],
                    "task_id": task.task_id,
                    "source_message_id": message_id,
                    "action": record["action"],
                    "subject_id": record["subject_id"],
                    "evidence_ids": list(record.get("evidence_ids") or []),
                    "outcome": "completed",
                    "outcome_evidence_ids": [],
                    "outcome_ref": message_id,
                    "outcome_reason": "report_projection_recorded",
                })
            record_quality_advice_events(projected, outcomes)
        report = await self.generator.generate(ReportRequest(
            task=task, findings=projected.findings, evidence=projected.evidence,
            verifications=projected.verifications,
            collaboration=collaboration_summary(projected),
        ))
        payload = {"report": report.model_dump(mode="json")}
        if outcomes:
            payload["quality_advice_outcomes"] = outcomes
        message = AgentMessage(
            message_id=message_id, task_id=task.task_id, sender=self.name,
            message_type=AgentMessageType.REPORT_RESULT, payload=payload,
        )
        return AgentResult(
            agent_name=self.name, messages=[message], reports=[report],
            artifacts=[report.artifact_uri] if report.artifact_uri else [],
        )
