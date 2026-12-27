from datetime import datetime, timedelta, timezone
from typing import get_type_hints
from collections.abc import Mapping, Sequence

import pytest

from vulnagent.agent_runtime import (
    AgentRoute,
    AgentRouter,
    AgentRuntime,
    AgentSuite,
    RouteDecision,
    RuntimePolicy,
    RuntimeState,
    Supervisor,
    ToolEnabledAgent,
    ToolRegistry,
    ToolSpec,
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
from vulnagent.agents.base import BaseAgent
from vulnagent.analyzers.binary.reverse import (
    MockBinaryReverseAnalyzer,
)
from vulnagent.analyzers.source.audit import (
    MockSourceAuditor,
)
from vulnagent.analyzers.source.parser import (
    MockSourceParser,
)
from vulnagent.contracts import (
    AgentMessage,
    AgentMessageType,
    AgentResult,
    AnalysisContext,
    EventType,
    Evidence,
    EvidenceType,
    FuzzRequest,
    FuzzResult,
    SourceAnalysisResult,
    Target,
    TargetType,
    Task,
    VerificationContext,
    VerificationResult,
    VulnerabilityCandidate,
    VulnerabilityStatus,
)
from vulnagent.fuzz.mock import MockFuzzEngine
from vulnagent.report.generator import MockReportGenerator
from vulnagent.verification.verifier import MockVerifier


# ============================================================
# Test doubles
# ============================================================


def nested_keys(value) -> set[str]:
    """Collect mapping keys recursively without inspecting text values."""
    if isinstance(value, Mapping):
        return {
            str(key).casefold().replace("-", "_")
            for key in value
        } | {
            nested
            for item in value.values()
            for nested in nested_keys(item)
        }
    if isinstance(value, Sequence) and not isinstance(
        value,
        (str, bytes, bytearray),
    ):
        return {
            nested
            for item in value
            for nested in nested_keys(item)
        }
    return set()


class EmptySourceAuditor:
    """Source auditor returning no vulnerabilities."""

    async def audit(
        self,
        result: SourceAnalysisResult,
    ) -> list[VulnerabilityCandidate]:
        return []


class SurfaceMockSourceAuditor(MockSourceAuditor):
    """Mock discovery whose finding carries a concrete, testable lead.

    R4 keeps a static lead at UNVERIFIED unless it declares a file/line and a
    testable surface; this fixture lets status-propagation tests reach the
    injected verifier.
    """

    async def audit(
        self,
        result: SourceAnalysisResult,
    ) -> list[VulnerabilityCandidate]:
        findings = await super().audit(result)
        enriched: list[VulnerabilityCandidate] = []
        for finding in findings:
            location = finding.location
            if location is not None and location.line_start is None:
                location = location.model_copy(
                    update={"line_start": 1, "line_end": 1},
                )
            metadata = dict(finding.metadata or {})
            metadata.setdefault("test_surface", {"entry": "mock-fixture"})
            enriched.append(
                finding.model_copy(
                    update={"location": location, "metadata": metadata},
                )
            )
        return enriched


class InvalidStatusAuditor:
    """Malicious/invalid discovery implementation.

    Discovery agents are not allowed to directly emit a final
    vulnerability status such as CONFIRMED.
    """

    async def audit(
        self,
        result: SourceAnalysisResult,
    ) -> list[VulnerabilityCandidate]:
        return [
            VulnerabilityCandidate(
                vulnerability_id="invalid",
                task_id=result.task_id,
                title="invalid",
                vulnerability_type="invalid",
                description=(
                    "Discovery attempted to bypass verification."
                ),
                target_id=result.target_id,
                source_agent="source_audit",
                confidence=0.5,
                status=VulnerabilityStatus.CONFIRMED,
            )
        ]


class ExplodingSourceAuditor:
    """Auditor used to verify runtime exception fallback."""

    async def audit(
        self,
        result: SourceAnalysisResult,
    ) -> list[VulnerabilityCandidate]:
        raise RuntimeError(
            "source auditor boom"
        )


class BudgetRefusingAuditor:
    """Auditor that hits the spend guard before any remote request is sent."""

    async def audit(
        self,
        result: SourceAnalysisResult,
    ) -> list[VulnerabilityCandidate]:
        from vulnagent.llm.spend_ledger import SpendBlocked

        raise SpendBlocked("quota_missing_or_exhausted", scope="day:2026-12-12")


class PrivateTraceAgent(BaseAgent):
    """Agent attempting to place a reserved private field in trace."""

    name = "private_trace_agent"

    async def run(
        self,
        task: Task,
        context: AnalysisContext,
    ) -> AgentResult:
        return AgentResult(
            agent_name=self.name,
            messages=[
                AgentMessage(
                    message_id="private-message",
                    task_id=task.task_id,
                    sender=self.name,
                    message_type=AgentMessageType.ANALYSIS_RESULT,
                    payload={
                        "summary": {
                            "private_reasoning": "must not enter trace"
                        }
                    },
                )
            ],
        )


class RetryVerifier:
    """Verifier that always requests one more analysis pass."""

    async def verify(
        self,
        candidate: VulnerabilityCandidate,
        context: VerificationContext,
    ) -> VerificationResult:
        return VerificationResult(
            vulnerability_id=candidate.vulnerability_id,
            task_id=candidate.task_id,
            status=VulnerabilityStatus.UNCERTAIN,
            confidence=candidate.confidence,
            rationale=(
                "More analysis requested by test verifier."
            ),
            evidence_ids=[
                item.evidence_id
                for item in context.evidence
            ],
            metadata={
                "request_additional_analysis": True,
            },
        )


class StatusVerifier:
    """Verifier returning one explicitly configured final status."""

    def __init__(
        self,
        status: VulnerabilityStatus,
    ) -> None:
        self.status = status

    async def verify(
        self,
        candidate: VulnerabilityCandidate,
        context: VerificationContext,
    ) -> VerificationResult:
        return VerificationResult(
            vulnerability_id=candidate.vulnerability_id,
            task_id=candidate.task_id,
            status=self.status,
            confidence=candidate.confidence,
            rationale=(
                "Explicit verification boundary decision."
            ),
            evidence_ids=[
                item.evidence_id
                for item in context.evidence
            ],
        )


class LoopSupervisor(Supervisor):
    """Supervisor that tries to route to planner forever."""

    def decide(
        self,
        task: Task,
        context: AnalysisContext,
        state: RuntimeState,
    ) -> RouteDecision:
        return RouteDecision(
            AgentRoute.PLANNER,
            "repeat forever",
        )


class InvalidSupervisor(Supervisor):
    """Supervisor returning an illegal AgentRoute value."""

    def decide(
        self,
        task: Task,
        context: AnalysisContext,
        state: RuntimeState,
    ) -> RouteDecision:
        return RouteDecision(
            "not-a-route",  # type: ignore[arg-type]
            "invalid test route",
        )


class ExplodingSupervisor(Supervisor):
    """Supervisor throwing an unexpected runtime exception."""

    def decide(
        self,
        task: Task,
        context: AnalysisContext,
        state: RuntimeState,
    ) -> RouteDecision:
        raise RuntimeError(
            "supervisor boom"
        )


class ExampleToolAgent(ToolEnabledAgent):
    """Minimal ToolEnabledAgent used for ToolRegistry tests."""

    name = "example"

    async def run(
        self,
        task: Task,
        context: AnalysisContext,
    ) -> AgentResult:
        return AgentResult(
            agent_name=self.name,
        )


# ============================================================
# Runtime builders
# ============================================================


def build_runtime(
    *,
    source_agent=None,
    source_auditor=None,
    verifier=None,
    supervisor=None,
    policy=None,
    events=None,
    llm=None,
) -> AgentRuntime:
    """Create one fully injected mock AgentRuntime."""

    suite = AgentSuite(
        planner=PlannerAgent(),
        source_analysis=(
            source_agent
            or SourceAuditAgent(
                MockSourceParser(),
                source_auditor or MockSourceAuditor(),
            )
        ),
        binary_analysis=BinaryAnalysisAgent(
            MockBinaryReverseAnalyzer()
        ),
        fuzz=FuzzAgent(
            MockFuzzEngine()
        ),
        verification=VerificationAgent(
            verifier or MockVerifier()
        ),
        reviewer=ReviewerAgent(),
        report=ReportAgent(
            MockReportGenerator()
        ),
    )

    publisher = (
        events.append
        if events is not None
        else None
    )

    return AgentRuntime(
        suite.as_mapping(),
        supervisor=supervisor,
        policy=policy,
        publish_event=publisher,
        llm=llm,
    )


def make_task(
    target_type: TargetType = TargetType.SOURCE,
    metadata: dict | None = None,
) -> Task:
    """Create a minimal runtime task."""

    return Task(
        task_id="task",
        target=Target(
            target_id="target",
            path="fixture",
            target_type=target_type,
            metadata=metadata or {},
        ),
    )


# ============================================================
# RuntimeState tests
# ============================================================


def test_runtime_state_has_only_typed_routing_fields() -> None:
    """RuntimeState must not duplicate business context."""

    assert set(
        get_type_hints(RuntimeState)
    ) == {
        "task_id",
        "current_agent",
        "next_agent",
        "step_count",
        "route_history",
        "messages",
        "pending_actions",
        "completed_agents",
        "runtime_metadata",
        "observation",
    }


# ============================================================
# RuntimePolicy tests
# ============================================================


def test_runtime_policy_defaults() -> None:
    """V0.2 bounded runtime defaults must remain stable."""

    policy = RuntimePolicy()

    assert policy.max_agent_steps == 15
    assert policy.max_route_repeats == 2
    assert policy.max_analysis_retries == 1


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        (
            {
                "max_agent_steps": 0,
            },
            "max_agent_steps must be positive",
        ),
        (
            {
                "max_route_repeats": 0,
            },
            "max_route_repeats must be positive",
        ),
        (
            {
                "max_analysis_retries": -1,
            },
            "max_analysis_retries cannot be negative",
        ),
    ],
)
def test_runtime_policy_rejects_invalid_bounds(
    kwargs: dict,
    message: str,
) -> None:
    """Invalid runtime bounds must fail during construction."""

    with pytest.raises(
        ValueError,
        match=message,
    ):
        RuntimePolicy(
            **kwargs
        )


# ============================================================
# AgentRouter tests
# ============================================================


def test_router_accepts_valid_route() -> None:
    """Legal routes pass through the Router."""

    router = AgentRouter(
        RuntimePolicy(
            max_agent_steps=5,
            max_route_repeats=2,
        )
    )

    decision = router.resolve(
        AgentRoute.SOURCE_ANALYSIS,
        [],
    )

    assert (
        decision.route
        is AgentRoute.SOURCE_ANALYSIS
    )

    assert (
        decision.fallback_used
        is False
    )


def test_router_rejects_invalid_route() -> None:
    """Unknown supervisor output must never enter the graph."""

    router = AgentRouter()

    decision = router.resolve(
        "illegal-agent-route",
        [],
    )

    assert (
        decision.route
        is AgentRoute.REPORT
    )

    assert (
        decision.fallback_used
        is True
    )

    assert (
        "invalid supervisor route"
        in decision.reason
    )


def test_router_invalid_route_after_report_finishes() -> None:
    """If report already executed, fallback must terminate."""

    router = AgentRouter()

    decision = router.resolve(
        "illegal-agent-route",
        [
            AgentRoute.REPORT.value,
        ],
    )

    assert (
        decision.route
        is AgentRoute.FINISH
    )

    assert (
        decision.fallback_used
        is True
    )


def test_router_allows_finish() -> None:
    """FINISH is always a legal non-executable destination."""

    router = AgentRouter()

    decision = router.resolve(
        AgentRoute.FINISH,
        [],
    )

    assert (
        decision.route
        is AgentRoute.FINISH
    )

    assert (
        decision.fallback_used
        is False
    )


def test_router_rejects_route_after_repeat_limit() -> None:
    """A route cannot execute more than max_route_repeats."""

    router = AgentRouter(
        RuntimePolicy(
            max_agent_steps=10,
            max_route_repeats=2,
        )
    )

    decision = router.resolve(
        AgentRoute.SOURCE_ANALYSIS,
        [
            "source_analysis",
            "source_analysis",
        ],
    )

    assert (
        decision.route
        is AgentRoute.REPORT
    )

    assert (
        decision.fallback_used
        is True
    )

    assert (
        "route repeat limit"
        in decision.reason
    )


def test_router_never_executes_agent_beyond_step_limit() -> None:
    """A fully exhausted Agent budget must terminate."""

    router = AgentRouter(
        RuntimePolicy(
            max_agent_steps=3,
            max_route_repeats=100,
        )
    )

    decision = router.resolve(
        AgentRoute.PLANNER,
        [
            "planner",
            "source_analysis",
            "verification",
        ],
    )

    assert (
        decision.route
        is AgentRoute.FINISH
    )

    assert (
        decision.fallback_used
        is True
    )

    assert (
        "step limit"
        in decision.reason
    )


def test_router_reserves_last_step_for_report() -> None:
    """The final executable slot should be reserved for Report."""

    router = AgentRouter(
        RuntimePolicy(
            max_agent_steps=3,
            max_route_repeats=100,
        )
    )

    decision = router.resolve(
        AgentRoute.PLANNER,
        [
            "planner",
            "planner",
        ],
    )

    assert (
        decision.route
        is AgentRoute.REPORT
    )

    assert (
        decision.fallback_used
        is True
    )

    assert (
        "step limit"
        in decision.reason
    )


# ============================================================
# Normal routing tests
# ============================================================


@pytest.mark.parametrize(
    (
        "target_type",
        "expected",
    ),
    [
        (
            TargetType.SOURCE,
            "source_analysis",
        ),
        (
            TargetType.PROJECT,
            "source_analysis",
        ),
        (
            TargetType.BINARY,
            "binary_analysis",
        ),
    ],
)
async def test_target_type_selects_analysis_route(
    target_type: TargetType,
    expected: str,
) -> None:
    """Planner must select source/binary analysis by target type."""

    task = make_task(
        target_type
    )

    result = await build_runtime().run(
        task,
        AnalysisContext(
            task=task
        ),
    )

    assert (
        result.state[
            "route_history"
        ][:2]
        == [
            "planner",
            expected,
        ]
    )

    assert (
        "fuzz"
        not in result.state[
            "route_history"
        ]
    )

    assert (
        result.state[
            "route_history"
        ][-1]
        == "report"
    )


async def test_zero_finding_routes_directly_to_report() -> None:
    """No findings should skip verification/reviewer."""

    task = make_task()

    result = await build_runtime(
        source_auditor=
            EmptySourceAuditor()
    ).run(
        task,
        AnalysisContext(
            task=task
        ),
    )

    assert (
        result.state[
            "route_history"
        ]
        == [
            "planner",
            "source_analysis",
            "report",
        ]
    )

    assert (
        result.context.findings
        == []
    )


# ============================================================
# Fuzz routing tests
# ============================================================


async def test_fuzz_requires_authorization_and_planner_value() -> None:
    """Dynamic execution requires explicit authorization and plan."""

    unauthorized = make_task(
        metadata={
            "dynamic_validation": True,
        }
    )

    unauthorized_result = (
        await build_runtime().run(
            unauthorized,
            AnalysisContext(
                task=unauthorized
            ),
        )
    )

    assert (
        "fuzz"
        not in unauthorized_result.state[
            "route_history"
        ]
    )

    authorized = make_task(
        metadata={
            "dynamic_validation": True,
            "fuzz_authorized": True,
        }
    )

    authorized_result = (
        await build_runtime().run(
            authorized,
            AnalysisContext(
                task=authorized
            ),
        )
    )

    assert (
        "fuzz"
        in authorized_result.state[
            "route_history"
        ]
    )

    fuzz_messages = [
        item
        for item
        in authorized_result.context.messages
        if item.message_type.value
        == "fuzz_result"
    ]

    assert fuzz_messages

    assert (
        fuzz_messages[0]
        .payload["executed"]
        is False
    )


async def test_unauthorized_mock_fuzz_never_executes() -> None:
    """Mock fuzz engine must respect the authorization boundary."""

    result = await MockFuzzEngine().run(
        FuzzRequest(
            task_id="task",
            target_id="target",
            target_path="fixture",
            authorized=False,
        )
    )

    assert (
        result.executed
        is False
    )


# ============================================================
# Analysis retry tests
# ============================================================


async def test_verification_additional_analysis_is_bounded() -> None:
    """Default policy permits exactly one additional analysis pass."""

    task = make_task()

    result = await build_runtime(
        verifier=RetryVerifier(),
        source_auditor=SurfaceMockSourceAuditor(),
    ).run(
        task,
        AnalysisContext(
            task=task
        ),
    )

    assert (
        result.state[
            "route_history"
        ].count(
            "source_analysis"
        )
        == 2
    )

    assert (
        result.state[
            "route_history"
        ].count(
            "verification"
        )
        == 2
    )

    assert (
        result.state[
            "route_history"
        ][-2:]
        == [
            "reviewer",
            "report",
        ]
    )

    assert (
        result.state[
            "runtime_metadata"
        ].get(
            "analysis_retries",
            0,
        )
        == 1
    )


async def test_analysis_retry_can_be_disabled_by_policy() -> None:
    """max_analysis_retries=0 must disable additional analysis."""

    task = make_task()

    policy = RuntimePolicy(
        max_analysis_retries=0,
    )

    result = await build_runtime(
        verifier=RetryVerifier(),
        source_auditor=SurfaceMockSourceAuditor(),
        policy=policy,
    ).run(
        task,
        AnalysisContext(
            task=task
        ),
    )

    assert (
        result.state[
            "route_history"
        ].count(
            "source_analysis"
        )
        == 1
    )

    assert (
        result.state[
            "route_history"
        ].count(
            "verification"
        )
        == 1
    )

    assert (
        result.state[
            "runtime_metadata"
        ].get(
            "analysis_retries",
            0,
        )
        == 0
    )

    assert (
        "reviewer"
        in result.state[
            "route_history"
        ]
    )


async def test_analysis_retry_counter_matches_actual_retry_events() -> None:
    """Retry metadata and AGENT_RETRY events must agree."""

    events = []

    task = make_task()

    result = await build_runtime(
        verifier=RetryVerifier(),
        source_auditor=SurfaceMockSourceAuditor(),
        events=events,
    ).run(
        task,
        AnalysisContext(
            task=task
        ),
    )

    retry_events = [
        event
        for event in events
        if event.event_type
        is EventType.AGENT_RETRY
    ]

    assert (
        len(retry_events)
        == 1
    )

    assert (
        result.state[
            "runtime_metadata"
        ]["analysis_retries"]
        == 1
    )

    assert (
        retry_events[0]
        .payload["attempt"]
        == 1
    )

    assert (
        retry_events[0]
        .payload["max_attempts"]
        == 1
    )


# ============================================================
# Step limit and repeat-limit integration tests
# ============================================================


async def test_agent_step_limit_is_hard_bound_and_forces_safe_report() -> None:
    """Actual Agent executions must never exceed max_agent_steps."""

    task = make_task()

    policy = RuntimePolicy(
        max_agent_steps=3,
        max_route_repeats=100,
    )

    result = await build_runtime(
        supervisor=LoopSupervisor(),
        policy=policy,
    ).run(
        task,
        AnalysisContext(
            task=task
        ),
    )

    assert (
        result.step_limit_reached
        is True
    )

    assert result.execution_failed is False

    assert (
        result.state[
            "route_history"
        ]
        == [
            "planner",
            "planner",
            "report",
        ]
    )

    assert (
        result.state[
            "step_count"
        ]
        == len(
            result.state[
                "route_history"
            ]
        )
        == 3
    )

    assert (
        result.state[
            "step_count"
        ]
        <= policy.max_agent_steps
    )

    assert (
        result.context.reports
    )


async def test_route_repeat_limit_falls_back_after_exact_bound() -> None:
    """Third request for same route must not execute."""

    task = make_task()

    policy = RuntimePolicy(
        max_agent_steps=10,
        max_route_repeats=2,
    )

    result = await build_runtime(
        supervisor=LoopSupervisor(),
        policy=policy,
    ).run(
        task,
        AnalysisContext(
            task=task
        ),
    )

    assert (
        result.state[
            "route_history"
        ].count(
            "planner"
        )
        == 2
    )

    assert (
        result.state[
            "route_history"
        ][-1]
        == "report"
    )

    assert (
        result.state[
            "runtime_metadata"
        ]["fallback_used"]
        is True
    )

    assert (
        "route repeat limit"
        in result.termination_reason
    )

    assert result.execution_failed is False


# ============================================================
# Invalid route tests
# ============================================================


async def test_invalid_supervisor_route_does_not_crash() -> None:
    """An invalid AgentRoute should safely fall back to Report."""

    task = make_task()

    result = await build_runtime(
        supervisor=InvalidSupervisor()
    ).run(
        task,
        AnalysisContext(
            task=task
        ),
    )

    assert (
        result.state[
            "route_history"
        ]
        == [
            "report",
        ]
    )

    assert (
        result.context.reports
    )

    assert (
        result.state[
            "runtime_metadata"
        ]["fallback_used"]
        is True
    )

    assert (
        "invalid supervisor route"
        in result.termination_reason
    )

    assert result.execution_failed is True


def test_non_public_docker_route_reason_keeps_safe_failure_category() -> None:
    """Long multiline daemon errors keep a bounded category, not raw detail."""

    raw_reason = (
        "fuzz execution failed: docker daemon error (125): "
        "docker: request returned 500 Internal Server Error for API route "
        "http://%2F%2F.%2Fpipe%2FdockerDesktopLinuxEngine/v1.56/containers/create\n"
        "Run 'docker run --help' for more information"
    )

    decision = AgentRuntime._public_route_decision(
        RouteDecision(AgentRoute.REPORT, raw_reason, fallback_used=True)
    )

    assert decision.reason == "Docker daemon error (125, HTTP 500)"
    assert len(decision.reason) <= 256
    assert "dockerDesktopLinuxEngine" not in decision.reason


# ============================================================
# Supervisor exception fallback tests
# ============================================================


async def test_supervisor_exception_falls_back_to_report() -> None:
    """Unexpected supervisor failure must not crash LangGraph."""

    task = make_task()

    result = await build_runtime(
        supervisor=ExplodingSupervisor()
    ).run(
        task,
        AnalysisContext(
            task=task
        ),
    )

    assert (
        result.state[
            "route_history"
        ]
        == [
            "report",
        ]
    )

    assert (
        result.context.reports
    )

    assert (
        result.state[
            "runtime_metadata"
        ]["fallback_used"]
        is True
    )

    assert (
        "supervisor execution failed"
        in result.termination_reason
    )

    assert result.execution_failed is True


# ============================================================
# Agent exception fallback tests
# ============================================================


async def test_agent_exception_falls_back_to_report_with_trace() -> None:
    """Agent failure should produce ERROR trace and safe Report fallback."""

    task = make_task()

    result = await build_runtime(
        source_auditor=
            ExplodingSourceAuditor()
    ).run(
        task,
        AnalysisContext(
            task=task
        ),
    )

    assert (
        result.state[
            "route_history"
        ]
        == [
            "planner",
            "source_analysis",
            "report",
        ]
    )

    assert (
        result.context.reports
    )

    error_messages = [
        message
        for message
        in result.context.messages
        if message.message_type.value
        == "error"
    ]

    assert error_messages

    last_error = (
        error_messages[-1]
    )

    assert (
        last_error.payload[
            "route"
        ]
        == "source_analysis"
    )

    assert last_error.payload["error"] == "agent execution failed"
    assert last_error.payload["error_type"] == "RuntimeError"

    metadata = result.state[
        "runtime_metadata"
    ]

    assert (
        metadata[
            "fallback_used"
        ]
        is True
    )

    assert (
        metadata[
            "last_agent_error"
        ]["route"]
        == "source_analysis"
    )

    assert (
        metadata[
            "last_agent_error"
        ]["agent"]
        == "source_audit"
    )

    assert metadata["last_agent_error"]["error"] == (
        "agent execution failed"
    )
    assert metadata["last_agent_error"]["error_type"] == "RuntimeError"

    assert (
        result.state[
            "messages"
        ]
        == result.context.messages
    )

    assert (
        result.state[
            "step_count"
        ]
        == len(
            result.state[
                "route_history"
            ]
        )
    )

    assert (
        "agent execution failed"
        in result.termination_reason
    )

    assert result.execution_failed is True


async def test_runtime_binds_the_task_budget_scope_for_the_stage() -> None:
    """P0-04: every paid call inside a stage also charges the task scope."""

    from vulnagent.llm.call_context import current_task_spend_scopes

    class ScopeAuditor:
        seen: list[tuple[str, ...]] = []

        async def audit(self, result):
            self.seen.append(current_task_spend_scopes())
            return []

    class Ledger:
        seeded: list[str] = []

        def ensure_task_scope(self, task_scope: str) -> str:
            self.seeded.append(task_scope)
            return f"task:{task_scope}"

    auditor, ledger = ScopeAuditor(), Ledger()
    task = make_task()

    await build_runtime(source_auditor=auditor, llm=type("L", (), {"spend_ledger": ledger})()).run(
        task, AnalysisContext(task=task))

    assert set(ledger.seeded) == {"task"}
    assert auditor.seen == [("task:task",)]


async def test_budget_refusal_is_not_collapsed_into_a_generic_failure() -> None:
    """P1: a refused paid call must stay distinguishable from a crash."""

    task = make_task()

    result = await build_runtime(
        source_auditor=BudgetRefusingAuditor()
    ).run(
        task,
        AnalysisContext(task=task),
    )

    error_messages = [
        message
        for message in result.context.messages
        if message.message_type is AgentMessageType.ERROR
    ]
    refusal = error_messages[-1].payload["refusal"]
    assert refusal["code"] == "budget_exhausted"
    assert refusal["scope"] == "day:2026-12-12"
    assert refusal["sent"] is False

    metadata = result.state["runtime_metadata"]
    assert metadata["refusal_code"] == "budget_exhausted"
    assert "remote call refused" in result.termination_reason
    assert metadata["last_agent_error"]["refusal"]["reason"] == (
        "quota_missing_or_exhausted")
    # The refusal is an accounting fact, not a crash: the report fallback
    # still runs, but the task is marked failed by the existing rule.
    assert result.context.reports
    assert result.execution_failed is True


async def test_task_budget_exhaustion_before_fuzz_has_a_distinct_stop_code() -> None:
    task = make_task(metadata={
        "analysis_mode": "research",
        "fuzz_authorized": True,
        "time_budget_seconds": 0,
    })
    result = await build_runtime().run(task, AnalysisContext(task=task))

    runtime_metadata = result.state["runtime_metadata"]
    assert result.execution_failed is True
    assert runtime_metadata["termination_code"] == "budget_exhausted"
    assert runtime_metadata["termination_detail"] == "task_budget_exhausted_before_fuzz"


async def test_partial_fuzz_failure_still_routes_durable_candidates_to_verification() -> None:
    class PartialCrashEngine:
        async def run(self, request):
            evidence = Evidence(
                evidence_id="ev-partial-crash",
                task_id=request.task_id,
                evidence_type=EvidenceType.CRASH_LOG,
                source="controlled_fuzzer",
                description="Crash from a completed fuzz chunk",
                data={"run_id": "0123456789abcdef0123"},
                reliability=0.9,
                created_by="fuzz",
            )
            return FuzzResult(
                task_id=request.task_id, target_id=request.target_id,
                executed=True, crashes=1, evidence=[evidence],
                metadata={
                    "failed": True, "reason": "later chunk outcome unknown",
                    "crash_candidates": [{
                        "vulnerability_id": "candidate-partial",
                        "title": "Observed fuzz crash",
                        "evidence_ids": [evidence.evidence_id],
                        "location": {"file_path": "src/parser.c", "line_start": 12},
                        "metadata": {"run_id": "0123456789abcdef0123"},
                    }],
                },
            )

    class VerifierSpy:
        def __init__(self):
            self.seen = []

        async def verify(self, candidate, context):
            self.seen.append((candidate.vulnerability_id, context.task_id))
            return VerificationResult(
                vulnerability_id=candidate.vulnerability_id,
                task_id=candidate.task_id,
                status=VulnerabilityStatus.UNCERTAIN,
                confidence=0.0,
                rationale="Partial execution requires a later replay.",
                evidence_ids=[item.evidence_id for item in context.evidence],
            )

    task = make_task(metadata={
        "analysis_mode": "research", "fuzz_authorized": True,
        "time_budget_seconds": 60,
    })
    verifier = VerifierSpy()
    runtime = build_runtime(verifier=verifier)
    runtime._agents[AgentRoute.FUZZ.value].engine = PartialCrashEngine()
    result = await runtime.run(task, AnalysisContext(task=task))

    assert "fuzz" in result.state["route_history"]
    assert "verification" in result.state["route_history"], result.state["runtime_metadata"]
    assert verifier.seen == [("candidate-partial", task.task_id)]
    assert result.state["runtime_metadata"]["execution_failed"] is True
    assert result.state["runtime_metadata"][
        "partial_fuzz_candidates_pending_verification"
    ] == 1
    assert result.context.reports


async def test_partial_fuzz_failure_without_candidates_falls_back_to_report() -> None:
    class FailedEngine:
        async def run(self, request):
            return FuzzResult(
                task_id=request.task_id,
                target_id=request.target_id,
                metadata={"failed": True, "reason": "runner outcome unknown"},
            )

    task = make_task(metadata={
        "analysis_mode": "research", "fuzz_authorized": True,
        "time_budget_seconds": 60,
    })
    runtime = build_runtime()
    runtime._agents[AgentRoute.FUZZ.value].engine = FailedEngine()

    result = await runtime.run(task, AnalysisContext(task=task))

    assert result.state["route_history"] == ["planner", "fuzz", "report"]
    assert result.execution_failed is True
    assert result.state["runtime_metadata"]["execution_failed"] is True
    assert "verification" not in result.state["route_history"]
    assert result.context.reports


async def test_expired_task_deadline_skips_analysis_and_still_generates_report() -> None:
    task = make_task()
    context = AnalysisContext(task=task)
    context.metadata["task_execution"] = {
        "run_id": "0123456789abcdef0123",
        "deadline_at": (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat(),
    }

    result = await build_runtime().run(task, context)

    runtime_metadata = result.state["runtime_metadata"]
    assert result.state["route_history"] == ["report"]
    assert result.execution_failed is False
    assert runtime_metadata["termination_code"] == "budget_exhausted"
    assert runtime_metadata["termination_detail"] == (
        "task_deadline_expired_before_agent_route"
    )
    assert context.reports


async def test_invalid_task_deadline_fails_closed_to_report() -> None:
    task = make_task()
    context = AnalysisContext(task=task)
    context.metadata["task_execution"] = {
        "run_id": "0123456789abcdef0123",
        "deadline_at": "not-a-timezone-aware-deadline",
    }

    result = await build_runtime().run(task, context)

    runtime_metadata = result.state["runtime_metadata"]
    assert result.state["route_history"] == ["report"]
    assert result.execution_failed is False
    assert runtime_metadata["termination_code"] == "invalid_task_deadline"
    assert runtime_metadata["termination_detail"] == (
        "invalid_task_deadline_before_agent_route"
    )
    assert context.reports


async def test_discovery_is_candidate_and_evidence_first() -> None:
    """Discovery output must remain candidate + evidence backed."""

    task = make_task()

    result = await build_runtime().run(
        task,
        AnalysisContext(
            task=task
        ),
    )

    candidate_message = next(
        item
        for item
        in result.context.messages
        if item.message_type.value
        == "vulnerability_candidate"
    )

    verification_index = (
        result.state[
            "route_history"
        ].index(
            "verification"
        )
    )

    assert (
        candidate_message.evidence_ids
    )

    assert (
        result.context.findings[
            0
        ].evidence_ids
    )

    assert (
        verification_index
        > result.state[
            "route_history"
        ].index(
            "source_analysis"
        )
    )


async def test_runtime_rejects_final_status_from_discovery() -> None:
    """Discovery cannot bypass the Verification authority boundary."""

    task = make_task()

    result = await build_runtime(
        source_auditor=
            InvalidStatusAuditor()
    ).run(
        task,
        AnalysisContext(
            task=task
        ),
    )

    # Illegal finding must never be merged into AnalysisContext.
    assert all(
        finding.vulnerability_id
        != "invalid"
        for finding
        in result.context.findings
    )

    assert (
        result.state[
            "route_history"
        ]
        == [
            "planner",
            "source_analysis",
            "report",
        ]
    )

    assert (
        result.context.reports
    )

    error_messages = [
        message
        for message
        in result.context.messages
        if message.message_type.value
        == "error"
    ]

    assert error_messages

    assert error_messages[-1].payload["error"] == "agent execution failed"
    assert error_messages[-1].payload["error_type"] == (
        "ModuleExecutionError"
    )


@pytest.mark.parametrize(
    "status",
    [
        VulnerabilityStatus.CONFIRMED,
        VulnerabilityStatus.REJECTED,
        VulnerabilityStatus.UNCERTAIN,
    ],
)
async def test_only_verification_agent_applies_final_status(
    status: VulnerabilityStatus,
) -> None:
    """Only Verification may write final vulnerability states."""

    task = make_task()

    events = []
    result = await build_runtime(
        verifier=StatusVerifier(
            status
        ),
        source_auditor=SurfaceMockSourceAuditor(),
        events=events,
    ).run(
        task,
        AnalysisContext(
            task=task
        ),
    )

    assert (
        result.context.findings
    )

    assert {
        item.status
        for item
        in result.context.findings
    } == {
        status
    }

    event_types = {event.event_type for event in events}
    if status is VulnerabilityStatus.CONFIRMED:
        assert EventType.VULNERABILITY_CONFIRMED in event_types
    elif status is VulnerabilityStatus.REJECTED:
        assert EventType.VULNERABILITY_REJECTED in event_types

    assert {
        item.status
        for item
        in result.context.verifications
    } == {
        status
    }


# ============================================================
# Runtime trace tests
# ============================================================


async def test_runtime_trace_uses_messages_and_domain_events() -> None:
    """Trace should use structured messages/events rather than hidden reasoning."""

    events = []

    task = make_task()

    result = await build_runtime(
        events=events
    ).run(
        task,
        AnalysisContext(
            task=task
        ),
    )

    assert (
        result.state[
            "messages"
        ]
        == result.context.messages
    )

    event_types = {
        item.event_type
        for item in events
    }

    assert (
        EventType.AGENT_ROUTED
        in event_types
    )

    assert (
        EventType.AGENT_STARTED
        in event_types
    )

    assert (
        EventType.AGENT_FINISHED
        in event_types
    )

    assert (
        EventType.REVIEW_COMPLETED
        in event_types
    )

    assert (
        EventType.REPORT_GENERATED
        in event_types
    )


async def test_exception_trace_contains_failed_agent_event() -> None:
    """Agent failure must remain observable through DomainEvent trace."""

    events = []

    task = make_task()

    result = await build_runtime(
        source_auditor=
            ExplodingSourceAuditor(),
        events=events,
    ).run(
        task,
        AnalysisContext(
            task=task
        ),
    )

    failed_events = [
        event
        for event in events
        if (
            event.event_type
            is EventType.AGENT_FINISHED
            and event.payload.get(
                "success"
            )
            is False
        )
    ]

    assert failed_events

    failed = failed_events[-1]

    assert (
        failed.payload[
            "route"
        ]
        == "source_analysis"
    )

    assert failed.payload["error"] == "agent execution failed"
    assert failed.payload["error_type"] == "RuntimeError"

    assert (
        result.context.reports
    )


async def test_private_agent_reasoning_fields_do_not_enter_trace() -> None:
    events = []
    task = make_task()

    result = await build_runtime(
        source_agent=PrivateTraceAgent(),
        events=events,
    ).run(task, AnalysisContext(task=task))

    private_fields = {
        "chain_of_thought",
        "private_reasoning",
        "hidden_reasoning",
        "raw_cot",
        "reasoning_tokens",
    }
    assert nested_keys(
        [message.payload for message in result.context.messages]
    ).isdisjoint(private_fields)
    assert nested_keys(
        [event.payload for event in events]
    ).isdisjoint(private_fields)
    assert any(
        message.message_type is AgentMessageType.ERROR
        for message in result.context.messages
    )
    assert result.context.reports


async def test_runtime_step_count_matches_route_history() -> None:
    """step_count and route_history must describe the same executions."""

    task = make_task()

    result = await build_runtime().run(
        task,
        AnalysisContext(
            task=task
        ),
    )

    assert (
        result.state[
            "step_count"
        ]
        == len(
            result.state[
                "route_history"
            ]
        )
    )


async def test_runtime_checkpoint_marks_started_and_completed_agent_boundaries() -> None:
    runtime = build_runtime()
    task = make_task()
    checkpoints: list[AnalysisContext] = []
    runtime.set_context_checkpoint(
        lambda context: checkpoints.append(context.model_copy(deep=True))
    )

    result = await runtime.run(task, AnalysisContext(task=task))

    assert len(checkpoints) == 2 * len(result.state["route_history"])
    assert checkpoints
    phases = [
        snapshot.metadata["runtime_checkpoint"]["phase"]
        for snapshot in checkpoints
    ]
    assert phases == [
        phase
        for _ in result.state["route_history"]
        for phase in ("in_progress", "ready")
    ]
    for index, route in enumerate(result.state["route_history"]):
        started = checkpoints[index * 2].metadata["runtime_checkpoint"]
        completed = checkpoints[index * 2 + 1].metadata["runtime_checkpoint"]
        assert started["route"] == route
        assert started["route_history"] == result.state["route_history"][:index]
        assert completed["route"] == route
        assert completed["route_history"] == result.state["route_history"][:index + 1]
        assert completed["step_count"] == index + 1
    assert checkpoints[-1].reports == result.context.reports
    assert checkpoints[-1].messages == result.context.messages
    assert any(snapshot.reports for snapshot in checkpoints)


# ============================================================
# ToolRegistry tests
# ============================================================


async def test_tool_registry_exposes_logical_capabilities() -> None:
    """Agents should consume logical capability names."""

    async def adapter(
        value: int,
    ) -> int:
        return value + 1

    registry = ToolRegistry()

    registry.register(
        ToolSpec(
            "source.parse",
            "parse",
            adapter,
            "P2",
            "source",
        )
    )

    tool = registry.get(
        "source.parse"
    )

    assert (
        await tool.adapter(
            1
        )
        == 2
    )

    assert [
        item.name
        for item
        in registry.list_tools()
    ] == [
        "source.parse"
    ]

    agent = ExampleToolAgent(
        registry,
        [
            "source.parse",
        ],
    )

    assert (
        agent.tool_names
        == (
            "source.parse",
        )
    )

    assert (
        await agent.invoke_tool(
            "source.parse",
            2,
        )
        == 3
    )

    with pytest.raises(
        PermissionError
    ):
        await agent.invoke_tool(
            "binary.inspect",
            2,
        )
