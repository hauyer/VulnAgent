import pytest

from vulnagent.agents.base import BaseAgent
from vulnagent.contracts import (
    AgentResult,
    AnalysisContext,
    Evidence,
    EvidenceType,
    Target,
    TargetType,
    Task,
    TaskStatus,
    VulnerabilityCandidate,
)
from vulnagent.core.pipeline import Pipeline, PipelineStage


def make_context() -> AnalysisContext:
    task = Task(
        task_id="task",
        target=Target(
            target_id="target",
            path="fixture",
            target_type=TargetType.SOURCE,
        ),
    )
    return AnalysisContext(task=task)


def make_finding(identifier: str) -> VulnerabilityCandidate:
    return VulnerabilityCandidate(
        vulnerability_id=identifier,
        task_id="task",
        title=identifier,
        vulnerability_type="test",
        description="test finding",
        target_id="target",
        source_agent="test",
        confidence=0.5,
    )


class RecordingAgent(BaseAgent):
    name = "recording"

    def __init__(self, result: AgentResult) -> None:
        self.result = result
        self.calls = 0

    async def run(
        self,
        task: Task,
        context: AnalysisContext,
    ) -> AgentResult:
        self.calls += 1
        assert task is context.task
        return self.result


async def test_execute_stage_runs_only_the_supplied_agent() -> None:
    result = AgentResult(agent_name="recording")
    agent = RecordingAgent(result)
    context = make_context()

    returned = await Pipeline().execute_stage(
        PipelineStage(TaskStatus.ANALYZING, agent),
        context,
    )

    assert returned is result
    assert agent.calls == 1


def test_merge_aggregates_one_stage_result() -> None:
    context = make_context()
    finding = make_finding("finding-1")
    evidence = Evidence(
        evidence_id="evidence-1",
        task_id="task",
        evidence_type=EvidenceType.TOOL_RESULT,
        source="test",
        description="test evidence",
        reliability=0.5,
        created_by="test",
    )
    result = AgentResult(
        agent_name="test",
        findings=[finding],
        evidence=[evidence],
        artifacts=["artifact"],
    )

    Pipeline.merge(context, result)

    assert context.findings == [finding]
    assert context.evidence == [evidence]
    assert context.artifacts == ["artifact"]


def test_verification_merge_replaces_discovery_findings() -> None:
    context = make_context()
    original = make_finding("original")
    verified = make_finding("verified")
    context.findings = [original]

    Pipeline.merge(
        context,
        AgentResult(
            agent_name="verification",
            findings=[verified],
            metadata={"dropped_ids": ["original"]},
        ),
        replace_findings=True,
    )

    assert context.findings == [verified]


def test_verification_merge_rejects_undeclared_dropped_findings() -> None:
    context = make_context()
    first = make_finding("finding-1")
    second = make_finding("finding-2")
    context.findings = [first, second]

    with pytest.raises(ValueError) as excinfo:
        Pipeline.merge(
            context,
            AgentResult(agent_name="verification", findings=[first]),
            replace_findings=True,
            stage_route="verification",
        )

    message = str(excinfo.value)
    assert "finding-2" in message
    assert "verification" in message
    assert context.findings == [first, second]


def test_verification_merge_accepts_declared_dropped_findings() -> None:
    context = make_context()
    first = make_finding("finding-1")
    second = make_finding("finding-2")
    context.findings = [first, second]

    Pipeline.merge(
        context,
        AgentResult(
            agent_name="verification",
            findings=[first],
            metadata={"dropped_ids": {"finding-2"}},
        ),
        replace_findings=True,
    )

    assert context.findings == [first]


def test_verification_merge_accepts_full_return() -> None:
    context = make_context()
    first = make_finding("finding-1")
    second = make_finding("finding-2")
    context.findings = [first, second]

    returned = [make_finding("finding-1"), make_finding("finding-2")]
    Pipeline.merge(
        context,
        AgentResult(agent_name="verification", findings=returned),
        replace_findings=True,
    )

    assert context.findings == returned


def test_verification_merge_accepts_canonical_duplicate_ids() -> None:
    context = make_context()
    canonical = make_finding("finding-1")
    duplicate = make_finding("finding-2")
    context.findings = [canonical, duplicate]

    canonical.metadata["duplicate_ids"] = ["finding-2"]
    Pipeline.merge(
        context,
        AgentResult(agent_name="verification", findings=[canonical]),
        replace_findings=True,
    )

    assert context.findings == [canonical]


def test_merge_without_replace_keeps_append_semantics() -> None:
    context = make_context()
    first = make_finding("finding-1")
    second = make_finding("finding-2")
    context.findings = [first, second]

    Pipeline.merge(
        context,
        AgentResult(agent_name="source_analysis", findings=[first]),
    )

    assert context.findings == [first, second, first]
