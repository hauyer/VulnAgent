"""AUD-16 T4: the single optional FUZZ -> FUZZ observation reflow branch."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from vulnagent.agent_runtime.observation_loop import ObservationLoopPlanner
from vulnagent.agent_runtime.router import AgentRoute
from vulnagent.agent_runtime.state import initial_runtime_state
from vulnagent.agent_runtime.supervisor import Supervisor
from vulnagent.contracts import (
    AgentMessage,
    AgentMessageType,
    AnalysisContext,
    Target,
    TargetType,
    Task,
)

BASE_TIME = datetime(2026, 11, 4, 9, 0, tzinfo=timezone.utc)

ALL_ROUTES = {
    "planner",
    "source_analysis",
    "fuzz",
    "verification",
    "reviewer",
    "report",
}


def _task(mode: str | None = None, *, authorized: bool = False) -> Task:
    metadata: dict[str, object] = {}
    if mode is not None:
        metadata["analysis_mode"] = mode
    if authorized:
        metadata["fuzz_authorized"] = True
    return Task(
        task_id="task-1",
        target=Target(
            target_id="target-1",
            path="benchmark/01",
            target_type=TargetType.PROJECT,
            metadata=metadata,
        ),
    )


def _plateau_payload() -> dict[str, object]:
    return {
        "task_id": "task-1",
        "target_id": "target-1",
        "executed": True,
        "crashes": 0,
        "coverage": 0.0,
        "metadata": {
            "stages": {
                "coverage_layers": {
                    "status": "ok",
                    "target_coverage_rate": 0.0,
                    "target_effectively_tested": True,
                    "reachable_not_observed": ["f1", "f2"],
                    "counts": {"dynamic_observed": 0},
                },
                "crash_clustering": {"total": 0, "clusters": 0},
                "harness_validity": {
                    "build_valid": True,
                    "preconditions_ok": True,
                    "input_reach_state": "reached",
                    "type_origin": "ok",
                    "smoke": "smoke_ok",
                },
            },
            "run_id": "run-1",
        },
    }


def _context() -> AnalysisContext:
    message = AgentMessage(
        message_id="message-1",
        task_id="task-1",
        sender="FuzzAgent",
        message_type=AgentMessageType.FUZZ_RESULT,
        payload=_plateau_payload(),
        created_at=BASE_TIME,
    )
    return AnalysisContext(
        task=_task(),
        messages=[message],
        metadata={
            "task_budget": {
                "status": "available",
                "remaining_task_budget_seconds": 300,
            },
        },
    )


def _state(*, current: str = "fuzz") -> dict[str, object]:
    state = dict(initial_runtime_state("task-1"))
    state["messages"] = list(_context().messages)
    state["current_agent"] = current
    state["route_history"] = ["planner", "fuzz"]
    return state


def test_no_reroute_when_fuzz_route_unavailable():
    supervisor = Supervisor(
        available_routes=ALL_ROUTES - {"fuzz"},
        observation_planner=ObservationLoopPlanner(),
    )

    decision = supervisor.decide(_task("research"), _context(), _state())

    assert decision.route is AgentRoute.VERIFICATION
    assert decision.metadata["observation_suppressed"] == "fuzz_route_unavailable"


def test_no_reroute_without_fuzz_authorization():
    supervisor = Supervisor(
        available_routes=ALL_ROUTES,
        observation_planner=ObservationLoopPlanner(),
    )

    decision = supervisor.decide(_task(), _context(), _state())

    assert decision.route is AgentRoute.VERIFICATION
    assert decision.metadata["observation_suppressed"] == "fuzz_not_authorized"


def test_research_mode_authorized():
    supervisor = Supervisor(
        available_routes=ALL_ROUTES,
        observation_planner=ObservationLoopPlanner(),
    )

    decision = supervisor.decide(_task("research"), _context(), _state())

    assert decision.route is AgentRoute.FUZZ
    assert decision.metadata["observation_loop"]["route"] == "fuzz"
    assert decision.metadata["observation_loop"]["targets"]


def test_native_mode_authorized():
    supervisor = Supervisor(
        available_routes=ALL_ROUTES,
        observation_planner=ObservationLoopPlanner(),
    )

    decision = supervisor.decide(_task("native_fuzz"), _context(), _state())

    assert decision.route is AgentRoute.FUZZ
    assert decision.metadata["observation_loop"]["route"] == "fuzz"
    assert decision.metadata["observation_loop"]["targets"]


def test_default_none_preserves_legacy_route():
    """Default None must keep the pre-change route, reason and metadata."""

    supervisor = Supervisor(available_routes=ALL_ROUTES)

    decision = supervisor.decide(_task("research"), _context(), _state())

    assert decision.route is AgentRoute.VERIFICATION
    assert decision.reason == "dynamic evidence is ready for verification"
    assert decision.metadata == {}
