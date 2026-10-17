"""P0-2: structured-output guard and visible-text budget."""

import pytest

from vulnagent.agent_runtime.output_guard import (
    DISCOVERY_ROUTES,
    OutputGuard,
)
from vulnagent.contracts import (
    AgentMessage,
    AgentMessageType,
    AgentResult,
    AnalysisContext,
    Evidence,
    EvidenceType,
    Target,
    TargetType,
    Task,
    VulnerabilityCandidate,
    VulnerabilityLocation,
)
from vulnagent.agents.base import BaseAgent


def _long_text(limit: int = 6000) -> str:
    return "x" * limit


def _candidate(task_id: str, *, description: str) -> VulnerabilityCandidate:
    return VulnerabilityCandidate(
        vulnerability_id="vuln-1",
        task_id=task_id,
        title="candidate",
        vulnerability_type="buffer_overflow",
        cwe_id="CWE-125",
        description=description,
        target_id="target",
        location=VulnerabilityLocation(file_path="/srv/main.c", line_start=3),
        source_agent="source_audit",
        confidence=0.7,
        evidence_ids=["ev-1"],
    )


def _result(task_id: str) -> AgentResult:
    return AgentResult(
        agent_name="source_audit",
        messages=[
            AgentMessage(
                message_id="msg-1",
                task_id=task_id,
                sender="source_audit",
                receiver="verification",
                message_type=AgentMessageType.VULNERABILITY_CANDIDATE,
                payload={
                    "note": _long_text(),
                    "nested": {"rationale": _long_text(5000)},
                    "short": "keep",
                },
                evidence_ids=["ev-1"],
            )
        ],
        findings=[
            _candidate(task_id, description=_long_text())
        ],
        evidence=[
            Evidence(
                evidence_id="ev-1",
                task_id=task_id,
                evidence_type=EvidenceType.SOURCE_LOCATION,
                source="source_audit",
                description=_long_text(),
                data={"snippet": _long_text()},
                reliability=0.9,
                created_by="source_audit",
            )
        ],
    )


def test_guard_truncates_visible_text_and_records_each_cut() -> None:
    guard = OutputGuard(max_text_chars=100)
    result = _result("task-1")

    guarded = guard.guard(result)

    assert len(guarded.messages[0].payload["note"]) <= 100 + len("…[truncated]")
    assert len(guarded.findings[0].description) <= 100 + len("…[truncated]")
    assert len(guarded.evidence[0].description) <= 100 + len("…[truncated]")
    assert guarded.messages[0].payload["short"] == "keep"
    # Structured identity is untouched.
    assert guarded.findings[0].vulnerability_id == "vuln-1"
    assert guarded.evidence[0].evidence_id == "ev-1"
    assert len(guard.truncations) >= 4


def test_guard_leaves_short_output_untouched() -> None:
    guard = OutputGuard(max_text_chars=10000)
    result = _result("task-2")

    guarded = guard.guard(result)

    assert guard.truncations == []
    assert guarded.messages[0].payload["note"] == result.messages[0].payload["note"]


def test_guard_preserves_schema_validation() -> None:
    guard = OutputGuard(max_text_chars=50)
    result = _result("task-3")

    guarded = guard.guard(result)

    # The guarded copy is still a valid AgentResult / schema object.
    assert guarded.findings[0].status.value == "candidate"
    assert guarded.evidence[0].evidence_type is EvidenceType.SOURCE_LOCATION
    assert guarded.success is True


def test_discovery_routes_are_covered() -> None:
    assert "source_analysis" in DISCOVERY_ROUTES
    assert "binary_analysis" in DISCOVERY_ROUTES
    assert "fuzz" in DISCOVERY_ROUTES


# ---------------------------------------------------------------------------
# Runtime integration: a discovery agent with a bloated visible body must be
# bounded before it can enter the context / trace.
# ---------------------------------------------------------------------------


class BloatedSourceAgent(BaseAgent):
    """Discovery agent emitting an oversized visible description."""

    name = "source_audit"

    async def run(self, task: Task, context: AnalysisContext) -> AgentResult:
        candidate = _candidate(task.task_id, description=_long_text(9000))
        candidate.evidence_ids = ["ev-bloat"]
        return AgentResult(
            agent_name=self.name,
            findings=[candidate],
            evidence=[
                Evidence(
                    evidence_id="ev-bloat",
                    task_id=task.task_id,
                    evidence_type=EvidenceType.SOURCE_LOCATION,
                    source=self.name,
                    description=_long_text(9000),
                    data={},
                    reliability=0.9,
                    created_by=self.name,
                )
            ],
            messages=[
                AgentMessage(
                    message_id="msg-bloat",
                    task_id=task.task_id,
                    sender=self.name,
                    receiver="supervisor",
                    message_type=AgentMessageType.ANALYSIS_RESULT,
                    payload={"note": _long_text(9000)},
                )
            ],
        )


@pytest.mark.asyncio
async def test_runtime_bounds_discovery_visible_text() -> None:
    from vulnagent.agent_runtime import AgentRuntime, AgentSuite, RuntimePolicy
    from vulnagent.agents import (
        BinaryAnalysisAgent,
        FuzzAgent,
        PlannerAgent,
        ReportAgent,
        ReviewerAgent,
        VerificationAgent,
    )
    from vulnagent.analyzers.binary.reverse import MockBinaryReverseAnalyzer
    from vulnagent.analyzers.source.audit import MockSourceAuditor
    from vulnagent.analyzers.source.parser import MockSourceParser
    from vulnagent.fuzz.mock import MockFuzzEngine
    from vulnagent.report.generator import MockReportGenerator
    from vulnagent.verification.verifier import MockVerifier

    suite = AgentSuite(
        planner=PlannerAgent(),
        source_analysis=BloatedSourceAgent(),
        binary_analysis=BinaryAnalysisAgent(MockBinaryReverseAnalyzer()),
        fuzz=FuzzAgent(MockFuzzEngine()),
        verification=VerificationAgent(MockVerifier()),
        reviewer=ReviewerAgent(),
        report=ReportAgent(MockReportGenerator()),
    )
    runtime = AgentRuntime(
        suite.as_mapping(),
        policy=RuntimePolicy(max_visible_text_chars=200),
    )
    task = Task(
        task_id="task-bloat",
        target=Target(
            target_id="target",
            path="fixture",
            target_type=TargetType.SOURCE,
        ),
    )

    result = await runtime.run(task, AnalysisContext(task=task))

    assert result.execution_failed is False
    assert result.context.findings
    assert len(result.context.findings[0].description) <= 200 + len("…[truncated]")
    truncations = result.state["runtime_metadata"].get("output_truncations")
    assert truncations
    assert truncations[0]["original_chars"] == 9000
    assert truncations[0]["truncated_to"] == 200
