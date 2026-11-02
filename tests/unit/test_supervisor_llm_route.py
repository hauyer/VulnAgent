"""AUD-02 T5: llm_vulnerability routing, regressions and runtime authority."""

from __future__ import annotations

import pytest

from vulnagent.agent_runtime import (
    AgentRoute,
    AgentRuntime,
    Supervisor,
)
from vulnagent.agent_runtime.state import initial_runtime_state
from vulnagent.contracts import (
    ANALYSIS_MODE_COURSE_IMPORT,
    ANALYSIS_MODE_COURSE_TASK,
    ANALYSIS_MODE_KEY,
    ANALYSIS_MODE_LLM_VULNERABILITY,
    ANALYSIS_MODE_RESEARCH,
    AgentMessageType,
    AgentResult,
    AnalysisContext,
    Evidence,
    EvidenceType,
    ModuleExecutionError,
    Target,
    TargetType,
    Task,
    TaskStatus,
    VulnerabilityCandidate,
    VulnerabilityStatus,
)

AVAILABLE_ROUTES = {
    AgentRoute.PLANNER.value,
    AgentRoute.SOURCE_ANALYSIS.value,
    AgentRoute.BINARY_ANALYSIS.value,
    AgentRoute.COURSE_TASK.value,
    AgentRoute.FUZZ.value,
    AgentRoute.LLM_VULNERABILITY.value,
    AgentRoute.VERIFICATION.value,
    AgentRoute.REVIEWER.value,
    AgentRoute.REPORT.value,
}

#: Routes the llm_vulnerability discovery depends on and that must stay
#: available when the mode is set.
LLM_ROUTE_ORDER = [
    AgentRoute.PLANNER.value,
    AgentRoute.LLM_VULNERABILITY.value,
    AgentRoute.VERIFICATION.value,
    AgentRoute.REVIEWER.value,
    AgentRoute.REPORT.value,
    AgentRoute.FINISH.value,
]


def _task(
    analysis_mode: object = None,
    *,
    target_type: TargetType = TargetType.SOURCE,
) -> Task:
    metadata = {} if analysis_mode is None else {ANALYSIS_MODE_KEY: analysis_mode}
    return Task(
        task_id="task-llm",
        target=Target(
            target_id="target-llm",
            path="fixture",
            target_type=target_type,
            metadata=metadata,
        ),
    )


def _state(current: str | None, history: list[str] | None = None) -> dict:
    state = initial_runtime_state("task-llm")
    state["current_agent"] = current
    state["route_history"] = history if history is not None else (
        [current] if current else []
    )
    return state


def _decide(supervisor: Supervisor, task: Task, current: str | None, history=None):
    return supervisor.decide(task, AnalysisContext(task=task), _state(current, history))


def test_llm_vulnerability_mode_follows_the_formal_route_sequence() -> None:
    supervisor = Supervisor(available_routes=AVAILABLE_ROUTES)
    task = _task(ANALYSIS_MODE_LLM_VULNERABILITY)

    assert _decide(supervisor, task, None).route is AgentRoute.PLANNER
    assert _decide(
        supervisor, task, AgentRoute.PLANNER.value, [AgentRoute.PLANNER.value]
    ).route is AgentRoute.LLM_VULNERABILITY
    assert _decide(
        supervisor,
        task,
        AgentRoute.LLM_VULNERABILITY.value,
        [AgentRoute.PLANNER.value, AgentRoute.LLM_VULNERABILITY.value],
    ).route is AgentRoute.VERIFICATION
    assert _decide(
        supervisor,
        task,
        AgentRoute.VERIFICATION.value,
        [AgentRoute.PLANNER.value, AgentRoute.LLM_VULNERABILITY.value,
         AgentRoute.VERIFICATION.value],
    ).route is AgentRoute.REVIEWER
    assert _decide(
        supervisor, task, AgentRoute.REVIEWER.value,
        [AgentRoute.PLANNER.value, AgentRoute.LLM_VULNERABILITY.value,
         AgentRoute.VERIFICATION.value, AgentRoute.REVIEWER.value],
    ).route is AgentRoute.REPORT
    assert _decide(
        supervisor, task, AgentRoute.REPORT.value,
        [AgentRoute.PLANNER.value, AgentRoute.LLM_VULNERABILITY.value,
         AgentRoute.VERIFICATION.value, AgentRoute.REVIEWER.value,
         AgentRoute.REPORT.value],
    ).route is AgentRoute.FINISH


@pytest.mark.parametrize(
    ("analysis_mode", "expected"),
    [
        (ANALYSIS_MODE_COURSE_TASK, AgentRoute.COURSE_TASK),
        (ANALYSIS_MODE_RESEARCH, AgentRoute.FUZZ),
    ],
)
def test_existing_modes_keep_their_route(analysis_mode, expected) -> None:
    supervisor = Supervisor(available_routes=AVAILABLE_ROUTES)
    decision = _decide(
        supervisor, _task(analysis_mode), AgentRoute.PLANNER.value,
        [AgentRoute.PLANNER.value],
    )
    assert decision.route is expected


def test_default_source_and_binary_routes_are_unchanged() -> None:
    supervisor = Supervisor(available_routes=AVAILABLE_ROUTES)

    source = _decide(
        supervisor, _task(), AgentRoute.PLANNER.value, [AgentRoute.PLANNER.value],
    )
    assert source.route is AgentRoute.SOURCE_ANALYSIS

    binary = _decide(
        supervisor,
        _task(target_type=TargetType.BINARY),
        AgentRoute.PLANNER.value,
        [AgentRoute.PLANNER.value],
    )
    assert binary.route is AgentRoute.BINARY_ANALYSIS


def test_course_task_without_adapter_reports_execution_failure() -> None:
    supervisor = Supervisor(
        available_routes=AVAILABLE_ROUTES - {AgentRoute.COURSE_TASK.value}
    )
    decision = _decide(
        supervisor,
        _task(ANALYSIS_MODE_COURSE_TASK),
        AgentRoute.PLANNER.value,
        [AgentRoute.PLANNER.value],
    )
    assert decision.route is AgentRoute.REPORT
    assert decision.execution_failed is True


def test_conflicting_analysis_modes_fail_before_dispatch() -> None:
    supervisor = Supervisor(available_routes=AVAILABLE_ROUTES)
    task = _task([ANALYSIS_MODE_COURSE_TASK, ANALYSIS_MODE_LLM_VULNERABILITY])
    decision = _decide(
        supervisor, task, AgentRoute.PLANNER.value, [AgentRoute.PLANNER.value],
    )
    assert decision.route is AgentRoute.REPORT
    assert decision.execution_failed is True
    assert decision.fallback_used is False


def test_missing_llm_agent_route_reports_instead_of_raising_key_error() -> None:
    supervisor = Supervisor(
        available_routes=AVAILABLE_ROUTES - {AgentRoute.LLM_VULNERABILITY.value}
    )
    decision = _decide(
        supervisor,
        _task(ANALYSIS_MODE_LLM_VULNERABILITY),
        AgentRoute.PLANNER.value,
        [AgentRoute.PLANNER.value],
    )
    assert decision.route is AgentRoute.REPORT
    assert decision.execution_failed is True


def _candidate(status: VulnerabilityStatus) -> VulnerabilityCandidate:
    return VulnerabilityCandidate(
        vulnerability_id="vuln-llm-1",
        task_id="task-llm",
        title="local model canary",
        vulnerability_type="prompt_injection",
        description="synthetic canary",
        target_id="target-llm",
        source_agent="llm_vulnerability",
        producer="llm_vulnerability_scanner",
        confidence=0.3,
        evidence_ids=["evidence-1"],
        status=status,
    )


def _result(status: VulnerabilityStatus) -> AgentResult:
    return AgentResult(
        agent_name="llm_vulnerability",
        findings=[_candidate(status)],
    )


def test_discovery_authority_accepts_candidate_and_rejects_confirmed() -> None:
    task = _task(ANALYSIS_MODE_LLM_VULNERABILITY)
    evidence = Evidence(
        evidence_id="evidence-1",
        task_id=task.task_id,
        evidence_type=EvidenceType.TOOL_RESULT,
        source="llm_vulnerability_scanner",
        description="scan record",
        reliability=0.8,
        created_by="llm_vulnerability",
    )
    context = AnalysisContext(task=task, evidence=[evidence])

    # A discovery route may emit CANDIDATE findings that reference stored
    # evidence...
    AgentRuntime._validate_finding_authority(
        AgentRoute.LLM_VULNERABILITY, _result(VulnerabilityStatus.CANDIDATE), context
    )

    # ...but never a final verdict.
    with pytest.raises(ModuleExecutionError):
        AgentRuntime._validate_finding_authority(
            AgentRoute.LLM_VULNERABILITY, _result(VulnerabilityStatus.CONFIRMED), context
        )


def test_runtime_has_explicit_llm_vulnerability_message_and_status_mapping() -> None:
    task = _task(ANALYSIS_MODE_LLM_VULNERABILITY)
    message = AgentRuntime._request_message(
        task.task_id, AgentRoute.LLM_VULNERABILITY, "llm_vulnerability",
        AnalysisContext(task=task),
    )
    assert message.message_type is AgentMessageType.REQUEST_ANALYSIS
    assert message.receiver == "llm_vulnerability"
    assert message.payload["route"] == AgentRoute.LLM_VULNERABILITY.value
    assert AgentRuntime._task_status(AgentRoute.LLM_VULNERABILITY) is TaskStatus.ANALYZING

