"""P0-2 / P1-05: visible-text budget is a preview, never an edit of the fact."""

import hashlib

import pytest

from vulnagent.agent_runtime.output_guard import (
    DEFAULT_PREVIEW_CHARS,
    DISCOVERY_ROUTES,
    OutputGuard,
    TextPreview,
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


def test_long_text_yields_a_bounded_preview_and_records_each_cut() -> None:
    guard = OutputGuard(max_text_chars=100)
    result = _result("task-1")

    guarded = guard.guard(result)

    previews = guard.previews_by_location()
    note = previews["message:msg-1/payload/note"]
    assert note.truncated is True
    assert note.original_chars == 6000
    assert note.text.endswith("…[truncated]")
    assert len(note.text) <= 100 + len("…[truncated]")
    assert note.content_sha256 == hashlib.sha256(("x" * 6000).encode()).hexdigest()
    assert len(guard.truncations) >= 4
    assert all(item.original_chars > item.truncated_to for item in guard.truncations)
    assert guarded.metadata["visible_previews"]


def test_artifacts_are_never_rewritten() -> None:
    guard = OutputGuard(max_text_chars=100)
    result = _result("task-2")

    guarded = guard.guard(result)

    assert guarded.findings[0].model_dump() == result.findings[0].model_dump()
    assert guarded.evidence[0].model_dump() == result.evidence[0].model_dump()
    assert guarded.messages[0].payload == result.messages[0].payload
    # Same objects, not merely equal copies.
    assert guarded.findings[0] is result.findings[0]
    assert guarded.evidence[0] is result.evidence[0]
    assert guarded.messages[0] is result.messages[0]


def test_short_text_is_previewed_without_truncation() -> None:
    guard = OutputGuard(max_text_chars=10000)
    result = _result("task-3")
    result.findings[0].description = "short"
    result.evidence[0].description = "short"
    result.evidence[0].data = {"snippet": "short"}

    guard.guard(result)

    assert guard.truncations == []
    assert guard.previews_by_location()["finding:vuln-1/description"].truncated is False


@pytest.mark.parametrize(
    "length,truncated",
    [
        (DEFAULT_PREVIEW_CHARS - 1, False),
        (DEFAULT_PREVIEW_CHARS, False),
        (DEFAULT_PREVIEW_CHARS + 1, True),
        (20000, True),
    ],
)
def test_default_budget_boundary(length: int, truncated: bool) -> None:
    guard = OutputGuard()
    long_text = "y" * length
    result = _result("task-4")
    result.findings[0].description = long_text

    guarded = guard.guard(result)

    preview = guard.previews_by_location()["finding:vuln-1/description"]
    assert preview.truncated is truncated
    assert preview.original_chars == length
    assert preview.content_sha256 == hashlib.sha256(long_text.encode()).hexdigest()
    # The fact keeps its full length regardless of the display budget.
    assert len(guarded.findings[0].description) == length


def test_chinese_and_newlines_survive_the_projection() -> None:
    guard = OutputGuard(max_text_chars=10)
    text = "第一行\n第二行中文内容\r\n结尾"
    result = _result("task-5")
    result.findings[0].description = text

    guarded = guard.guard(result)

    preview = guard.previews_by_location()["finding:vuln-1/description"]
    assert preview.truncated is True
    assert preview.text.startswith(text[:10])
    assert guarded.findings[0].description == text


def test_nested_containers_are_walked_with_stable_locations() -> None:
    guard = OutputGuard(max_text_chars=5)
    result = _result("task-6")
    result.findings[0].metadata = {"outer": {"inner": ["ab", "cdefghij"]}}
    result.evidence[0].data = {"list": [{"deep": "0123456789"}]}

    guard.guard(result)

    locations = set(guard.previews_by_location())
    assert "finding:vuln-1/metadata/outer/inner[1]" in locations
    assert "evidence:ev-1/data/list[0]/deep" in locations
    assert guard.previews_by_location()["evidence:ev-1/data/list[0]/deep"].truncated is True


def test_discovery_routes_are_covered() -> None:
    assert "source_analysis" in DISCOVERY_ROUTES
    assert "binary_analysis" in DISCOVERY_ROUTES
    assert "fuzz" in DISCOVERY_ROUTES


# ---------------------------------------------------------------------------
# Runtime integration: a discovery agent with a bloated visible body is bounded
# in the trace, while the context keeps the full evidence.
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
async def test_runtime_bounds_display_without_editing_the_context() -> None:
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
    # The fact keeps its full body; only the trace carries a bounded preview.
    assert len(result.context.findings[0].description) == 9000
    truncations = result.state["runtime_metadata"].get("output_truncations")
    assert truncations
    assert truncations[0]["original_chars"] == 9000
    assert truncations[0]["truncated_to"] == 200
    previews = result.state["runtime_metadata"].get("visible_previews")
    assert previews
    assert all(len(item["content_sha256"]) == 64 for item in previews)
