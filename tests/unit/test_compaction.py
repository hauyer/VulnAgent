"""P1-1: context engineering — pointer messages and compaction."""

import pytest

from vulnagent.agent_runtime.compaction import (
    CompactionPolicy,
    compact_history,
    pointer_message,
)
from vulnagent.contracts import AgentMessage, AgentMessageType


def _message(
    task_id: str,
    index: int,
    *,
    message_type: AgentMessageType = AgentMessageType.ANALYSIS_RESULT,
    payload: dict | None = None,
) -> AgentMessage:
    return AgentMessage(
        message_id=f"msg-{index}",
        task_id=task_id,
        sender=f"agent-{index % 4}",
        receiver="supervisor",
        message_type=message_type,
        payload=payload or {"index": index, "bloat": "z" * 200},
    )


def test_compact_history_keeps_below_threshold_untouched() -> None:
    messages = [_message("t", i) for i in range(5)]
    policy = CompactionPolicy(threshold_messages=10, keep_recent=3)

    result = compact_history(messages, task_id="t", policy=policy)

    assert result == messages


def test_compact_history_collapses_old_messages_into_summary() -> None:
    history = [
        _message("t", 0, message_type=AgentMessageType.PLAN, payload={"selected_agents": ["source_analysis", "verification"]}),
        _message("t", 1, message_type=AgentMessageType.VULNERABILITY_CANDIDATE),
        _message("t", 2, message_type=AgentMessageType.VERIFICATION_RESULT, payload={"request_additional_analysis": True}),
        *[_message("t", 3 + i) for i in range(12)],
    ]
    policy = CompactionPolicy(threshold_messages=8, keep_recent=4)

    result = compact_history(history, task_id="t", policy=policy)

    assert len(result) == 1 + 4
    summary = result[0]
    assert summary.message_type is AgentMessageType.EVIDENCE_UPDATE
    assert summary.payload["kind"] == "context_compaction"
    assert summary.payload["compacted_message_count"] == 11
    assert "source_analysis" in summary.payload["selected_agents"]
    assert summary.payload["candidate_messages"] == 1
    assert summary.payload["verification_retry_requested"] is True
    # Verbose bodies are dropped from the summary.
    assert "bloat" not in str(summary.payload)


def test_pointer_message_keeps_body_free_of_long_content() -> None:
    message = pointer_message(
        task_id="t",
        sender="fuzz",
        receiver="supervisor",
        message_type=AgentMessageType.FUZZ_RESULT,
        payload={"executed": True, "crashes": 1},
        evidence_ids=["ev-1", "ev-2"],
        artifact_paths=["artifacts/fuzz/run-1.log"],
    )

    assert message.evidence_ids == ["ev-1", "ev-2"]
    assert message.payload["artifact_paths"] == ["artifacts/fuzz/run-1.log"]
    assert message.payload["executed"] is True
    # No raw fuzz log text may live in the pointer body.
    assert "crash" not in str(message.payload.get("log", ""))


def test_policy_rejects_invalid_bounds() -> None:
    with pytest.raises(ValueError, match="threshold_messages"):
        CompactionPolicy(threshold_messages=0)
    with pytest.raises(ValueError, match="keep_recent"):
        CompactionPolicy(keep_recent=0)
    with pytest.raises(ValueError, match="max_summary_chars"):
        CompactionPolicy(max_summary_chars=0)


@pytest.mark.asyncio
async def test_runtime_compacts_when_trace_exceeds_budget() -> None:
    from vulnagent.agent_runtime import (
        AgentRoute,
        AgentRuntime,
        AgentSuite,
        RouteDecision,
        RuntimePolicy,
        RuntimeState,
        Supervisor,
    )
    from vulnagent.agents import (
        BinaryAnalysisAgent,
        FuzzAgent,
        PlannerAgent,
        ReportAgent,
        ReviewerAgent,
        SourceAuditAgent,
        VerificationAgent,
    )
    from vulnagent.analyzers.binary.reverse import MockBinaryReverseAnalyzer
    from vulnagent.analyzers.source.audit import MockSourceAuditor
    from vulnagent.analyzers.source.parser import MockSourceParser
    from vulnagent.contracts import (
        AnalysisContext,
        Target,
        TargetType,
        Task,
    )
    from vulnagent.fuzz.mock import MockFuzzEngine
    from vulnagent.report.generator import MockReportGenerator
    from vulnagent.verification.verifier import MockVerifier

    class LoopSupervisor(Supervisor):
        def decide(
            self, task: Task, context: AnalysisContext, state: RuntimeState
        ) -> RouteDecision:
            return RouteDecision(AgentRoute.PLANNER, "repeat for compaction")

    suite = AgentSuite(
        planner=PlannerAgent(),
        source_analysis=SourceAuditAgent(MockSourceParser(), MockSourceAuditor()),
        binary_analysis=BinaryAnalysisAgent(MockBinaryReverseAnalyzer()),
        fuzz=FuzzAgent(MockFuzzEngine()),
        verification=VerificationAgent(MockVerifier()),
        reviewer=ReviewerAgent(),
        report=ReportAgent(MockReportGenerator()),
    )
    runtime = AgentRuntime(
        suite.as_mapping(),
        supervisor=LoopSupervisor(),
        policy=RuntimePolicy(
            max_agent_steps=6,
            max_route_repeats=100,
            context_compaction_threshold=5,
            context_keep_recent_messages=3,
        ),
    )
    task = Task(
        task_id="task-compact",
        target=Target(
            target_id="target",
            path="fixture",
            target_type=TargetType.SOURCE,
        ),
    )

    result = await runtime.run(task, AnalysisContext(task=task))

    assert result.state["runtime_metadata"].get("context_compacted") is True
    # Context view and graph trace must stay consistent after compaction.
    assert result.state["messages"] == result.context.messages
    assert any(
        item.message_type.value == "evidence_update"
        and item.payload.get("kind") == "context_compaction"
        for item in result.context.messages
    )
    assert len(result.context.messages) <= 1 + 3
