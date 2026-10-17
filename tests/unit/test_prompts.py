"""P1-2: three-layer prompt architecture."""

import pytest

from vulnagent.prompts import (
    CWE_REFERENCE,
    DELEGATION_SPECS,
    DelegationMessage,
    STABLE_PREFIX,
    delegation_spec,
    inject_knowledge,
    role_instructions,
)
from vulnagent.agent_runtime.router import AgentRoute
from vulnagent.agents.base import BaseAgent


def test_stable_prefix_is_byte_for_byte_stable() -> None:
    first = STABLE_PREFIX
    second = STABLE_PREFIX
    assert first == second
    assert "Available logical capabilities" in first
    assert "Output rule" in first


def test_role_instructions_cover_every_route() -> None:
    for route in AgentRoute:
        if route is AgentRoute.FINISH:
            continue
        assert role_instructions(route.value), f"missing instructions for {route.value}"


def test_every_delegation_spec_has_four_elements() -> None:
    for name, spec in DELEGATION_SPECS.items():
        assert spec.objective.strip(), f"{name}: objective missing"
        assert spec.output_format.strip(), f"{name}: output format missing"
        assert isinstance(spec.tools_and_sources, tuple)
        assert spec.boundaries.strip(), f"{name}: boundaries missing"


def test_delegation_payload_uses_four_element_keys() -> None:
    spec = delegation_spec("source_analysis")
    assert spec is not None
    payload = spec.as_payload()
    assert set(payload) == {
        "delegation_objective",
        "delegation_output_format",
        "delegation_tools_and_sources",
        "delegation_boundaries",
    }


def test_knowledge_is_injected_only_on_hit() -> None:
    # No hit -> empty (byte-identical untriggered prompts).
    assert inject_knowledge() == ""
    assert inject_knowledge(cwe_ids=["CWE-99999"]) == ""
    assert inject_knowledge(languages=["rust"]) == ""

    block = inject_knowledge(
        cwe_ids=["CWE-125", "CWE-787"],
        languages=["c"],
        max_entries=2,
    )
    assert "CWE-125" in block
    assert "CWE-787" in block
    assert "Out-of-bounds Read" in block
    assert "strcpy" in block
    assert "CWE-89" not in block  # not requested -> not injected


def test_cwe_reference_covers_guide_list() -> None:
    for cwe in ("CWE-125", "CWE-787", "CWE-416", "CWE-476", "CWE-119", "CWE-89"):
        assert cwe in CWE_REFERENCE


class DemoAgent(BaseAgent):
    name = "demo"
    instructions = role_instructions("planner")

    async def run(self, task, context):
        raise NotImplementedError


def test_base_agent_builds_three_layer_system_prompt() -> None:
    agent = DemoAgent()

    prompt = agent.build_system_prompt()

    assert prompt.startswith(STABLE_PREFIX)
    assert role_instructions("planner") in prompt

    enriched = agent.build_system_prompt(
        extra_knowledge=inject_knowledge(cwe_ids=["CWE-125"], languages=["c"])
    )
    assert enriched.startswith(STABLE_PREFIX)
    assert "CWE-125" in enriched
    # Stable head stays untouched at the front.
    assert enriched[: len(STABLE_PREFIX)] == STABLE_PREFIX


def test_every_agent_route_has_a_delegation_contract() -> None:
    for route in AgentRoute:
        if route is AgentRoute.FINISH:
            continue
        assert delegation_spec(route.value) is not None, (
            f"missing delegation contract for {route.value}"
        )


@pytest.mark.asyncio
async def test_runtime_request_messages_carry_delegation_contract() -> None:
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
        AgentMessage,
        Target,
        TargetType,
        Task,
    )
    from vulnagent.fuzz.mock import MockFuzzEngine
    from vulnagent.report.generator import MockReportGenerator
    from vulnagent.verification.verifier import MockVerifier

    class SourceThenReportSupervisor(Supervisor):
        def decide(
            self, task: Task, context: AnalysisContext, state: RuntimeState
        ) -> RouteDecision:
            if AgentRoute.SOURCE_ANALYSIS.value not in state["route_history"]:
                return RouteDecision(AgentRoute.SOURCE_ANALYSIS, "audit source")
            return RouteDecision(AgentRoute.REPORT, "finish")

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
        supervisor=SourceThenReportSupervisor(),
    )
    task = Task(
        task_id="task-delegation",
        target=Target(
            target_id="target",
            path="fixture",
            target_type=TargetType.SOURCE,
        ),
    )
    result = await runtime.run(task, AnalysisContext(task=task))

    request_messages = [
        item for item in result.context.messages
        if isinstance(item, AgentMessage) and item.sender == "supervisor"
    ]
    assert request_messages
    source_request = next(
        item for item in request_messages if item.payload.get("route") == "source_analysis"
    )
    assert source_request.payload["delegation_objective"]
    assert source_request.payload["delegation_output_format"]
    assert source_request.payload["delegation_tools_and_sources"]
    assert source_request.payload["delegation_boundaries"]
