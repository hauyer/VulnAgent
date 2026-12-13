"""A02/A03: quality-advice proposals, decisions, outcomes and recovery.

The event log is written by the Pipeline boundary from real AgentResult
messages, not by a test pre-filling ``context.metadata``.
"""
from __future__ import annotations

from vulnagent.agents import ReportAgent, ReviewerAgent
from vulnagent.agent_runtime.compaction import CompactionPolicy, compact_history
from vulnagent.contracts import (
    AgentMessage,
    AgentMessageType,
    AnalysisContext,
    Evidence,
    EvidenceType,
    Target,
    TargetType,
    Task,
    VerificationResult,
    VulnerabilityCandidate,
    VulnerabilityStatus,
)
from vulnagent.core.pipeline import Pipeline
from vulnagent.report.generator import StructuredReportGenerator
from vulnagent.utils.collaboration import (
    ADVISORY_ACCEPTED,
    ADVISORY_REJECTED,
    QUALITY_EVENT_DECISION,
    collaboration_summary,
    quality_advice_summary,
    record_quality_advice_events,
    record_quality_advice_messages,
)


def _task() -> Task:
    return Task(
        task_id="task-advice",
        target=Target(
            target_id="target-advice",
            path="fixtures/advice",
            target_type=TargetType.SOURCE,
        ),
    )


def _context() -> AnalysisContext:
    evidence = Evidence(
        evidence_id="ev-1",
        task_id="task-advice",
        evidence_type=EvidenceType.SOURCE_LOCATION,
        source="source_audit",
        description="candidate location",
        reliability=0.6,
        created_by="source_audit",
    )
    finding = VulnerabilityCandidate(
        vulnerability_id="vuln-1",
        task_id="task-advice",
        target_id="target-advice",
        title="candidate",
        vulnerability_type="command_injection",
        description="bounded test candidate",
        source_agent="source_audit",
        source_type="source",
        confidence=0.6,
        status=VulnerabilityStatus.CONFIRMED,
        evidence_ids=["ev-1"],
    )
    verdict = VerificationResult(
        vulnerability_id="vuln-1",
        task_id="task-advice",
        status=VulnerabilityStatus.CONFIRMED,
        confidence=0.6,
        rationale="independent replay",
        evidence_ids=["ev-1"],
    )
    return AnalysisContext(
        task=_task(), findings=[finding], evidence=[evidence],
        verifications=[verdict],
    )


async def _reviewed_context() -> AnalysisContext:
    context = _context()
    result = await ReviewerAgent().run(context.task, context)
    Pipeline().merge(context, result)
    return context


async def test_reviewer_proposals_reach_the_supervisor_and_stay_pending() -> None:
    context = await _reviewed_context()
    summary = collaboration_summary(context)
    quality = summary["quality_advice"]
    assert quality["record_count"] == 1
    record = quality["records"][0]
    assert record["decision"] == ADVISORY_ACCEPTED
    assert record["decided_by"] == "runtime_supervisor"
    assert record["outcome"] == "pending"
    assert quality["pending_count"] == 1
    assert summary["advisories"]["accepted_count"] == 1
    assert summary["advisories"]["accepted_completion_rate"] is None
    review_message = next(
        item for item in context.messages
        if item.message_type.value == "review_result"
    )
    assert record["evidence_ids"] == []
    assert review_message.payload["quality_advice_proposals"][0]["source_message_id"] == (
        review_message.message_id
    )
    assert context.metadata["quality_advice_events"][0]["event"] == "proposal"


async def test_report_consumer_completes_the_advice_and_survives_recovery() -> None:
    context = await _reviewed_context()
    agent = ReportAgent(StructuredReportGenerator())
    result = await agent.run(context.task, context)
    Pipeline().merge(context, result)
    summary = collaboration_summary(context)
    quality = summary["quality_advice"]
    assert quality["records"][0]["outcome"] == "completed"
    assert quality["pending_count"] == 0
    assert summary["advisories"]["accepted_completion_rate"] == 1.0
    assert result.reports[0].content["collaboration"]["quality_advice"][
        "records"
    ][0]["outcome"] == "completed"

    # The message trace is compacted, but the durable event log is metadata.
    from vulnagent.utils.collaboration import retain_collaboration

    retain_collaboration(context, context.messages[:-1])
    context.messages = compact_history(
        list(context.messages),
        task_id=context.task.task_id,
        policy=CompactionPolicy(threshold_messages=2, keep_recent=1),
    )
    restored = AnalysisContext.model_validate(context.model_dump(mode="json"))
    replay = await agent.run(restored.task, restored)
    replay_summary = replay.reports[0].content["collaboration"]
    assert replay_summary["quality_advice"]["records"][0]["outcome"] == "completed"
    assert replay_summary["advisories"]["accepted_completion_rate"] == 1.0


def test_explanation_only_advice_keeps_adoption_unknown() -> None:
    context = AnalysisContext(task=_task())
    context.metadata["dispatch_log"] = [
        {"task_id": "task-advice", "route": "planner", "agent": "planner"},
    ]
    context.messages.append(AgentMessage(
        message_id="plan-1",
        task_id="task-advice",
        sender="planner",
        receiver="supervisor",
        message_type=AgentMessageType.PLAN,
        payload={
            "selected_agents": ["planner"],
            "requested_capabilities": [],
            "rationale_summary": "bounded plan",
            "metadata": {
                "llm_advisory": {
                    "status": "accepted",
                    "used": True,
                    "rationale_summary": "explanation only",
                },
            },
        },
    ))
    summary = collaboration_summary(context)
    assert summary["plan"]["advisory_use"] == "explanation_only"
    assert summary["plan"]["model_adoption_rate"] is None
    assert summary["advisories"] is None
    assert summary["quality_advice"] is None


def test_duplicate_delivery_is_idempotent() -> None:
    import asyncio

    context = asyncio.run(_reviewed_context())
    review = next(
        item for item in context.messages
        if item.message_type.value == "review_result"
    )
    events = context.metadata["quality_advice_events"]
    appended = record_quality_advice_messages(context, [review])
    assert appended == []
    assert len(events) == 2
    summary = collaboration_summary(context)
    assert summary["quality_advice"]["record_count"] == 1
    assert summary["quality_advice"]["conflict_ids"] == []


def test_conflicting_decisions_are_explicit_not_last_writer_wins() -> None:
    import asyncio

    context = asyncio.run(_reviewed_context())
    advice_id = collaboration_summary(context)["quality_advice"]["records"][0]["id"]
    record_quality_advice_events(context, [{
        "schema": "quality-advice/1",
        "event_id": f"{advice_id}:decision:other",
        "event": QUALITY_EVENT_DECISION,
        "id": advice_id,
        "task_id": "task-advice",
        "action": "document_review_limitation",
        "subject_id": "SEVERITY_UNAVAILABLE:finding:vuln-1",
        "evidence_ids": [],
        "decision": ADVISORY_REJECTED,
        "decided_by": "human-reviewer",
        "decision_reason": "rejected by a second reviewer",
    }])
    quality = quality_advice_summary(context.metadata["quality_advice_events"])
    assert quality["conflict_ids"] == [advice_id]
    assert quality["records"][0]["decision"] == "unknown"
    assert quality["advisories"]["adoption_rate"] is None
    # Both original events remain available for review.
    assert len(context.metadata["quality_advice_events"]) >= 3
