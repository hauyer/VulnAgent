"""AUD-16 T7: bounded FUZZ integration through a fake agent.

The fake agent alternates ``Supervisor.decide`` with a simulated FUZZ execution
that always produces the same zero-progress payload.  With an injected
``ObservationLoopPlanner`` the loop may take exactly one extra FUZZ round; with
the default ``None`` planner the legacy single FUZZ round is preserved.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from vulnagent.agent_runtime.evidence_gap import PlannedAction
from vulnagent.agent_runtime.observation import collect_observations
from vulnagent.agent_runtime.observation_loop import (
    ObservationLoopPlanner,
    ProgressVerdict,
)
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
_FUZZ_ACTIONS = {PlannedAction.BOUNDED_FUZZ, PlannedAction.CHANGE_INPUT_STRATEGY}


def _task(mode: str | None = "research", *, authorized: bool = False) -> Task:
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


def _context() -> AnalysisContext:
    return AnalysisContext(
        task=_task(),
        metadata={
            "task_budget": {
                "status": "available",
                "remaining_task_budget_seconds": 300,
            },
        },
    )


def _state() -> dict[str, object]:
    return dict(initial_runtime_state("task-1"))


def _plateau_payload(run_id: str = "run-1") -> dict[str, object]:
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
            "run_id": run_id,
        },
    }


def _message(index: int) -> AgentMessage:
    return AgentMessage(
        message_id=f"message-{index}",
        task_id="task-1",
        sender="FuzzAgent",
        message_type=AgentMessageType.FUZZ_RESULT,
        payload=_plateau_payload(run_id=f"run-{index}"),
        created_at=BASE_TIME + timedelta(minutes=index),
    )


@pytest.fixture
def with_planner() -> Supervisor:
    return Supervisor(
        available_routes=ALL_ROUTES,
        observation_planner=ObservationLoopPlanner(),
    )


@pytest.fixture
def without_planner() -> Supervisor:
    return Supervisor(available_routes=ALL_ROUTES)


def _run_fake_agent(
    supervisor: Supervisor,
    *,
    task: Task | None = None,
    context: AnalysisContext | None = None,
    state: dict[str, object] | None = None,
) -> tuple[int, object, list[str], dict[str, object]]:
    """Run planner -> FUZZ (simulated) -> verification until a terminal route."""

    task = task or _task()
    context = context or _context()
    state = state or _state()
    fuzz_runs = 0
    for _ in range(20):
        decision = supervisor.decide(task, context, state)
        if decision.route is AgentRoute.PLANNER:
            state["route_history"].append(AgentRoute.PLANNER.value)
            state["current_agent"] = AgentRoute.PLANNER.value
            continue
        if decision.route is AgentRoute.FUZZ:
            fuzz_runs += 1
            state["route_history"].append(AgentRoute.FUZZ.value)
            state["current_agent"] = AgentRoute.FUZZ.value
            message = _message(fuzz_runs)
            state["messages"].append(message)
            context.messages.append(message)
            # Emulate Runtime._record_observation_plan persisting the public
            # plan, so the next round sees a previous ledger digest.
            plan = decision.metadata.get("observation_loop")
            if isinstance(plan, dict):
                context.metadata["observation_loop"] = dict(plan)
                state["observation"] = dict(plan)
            continue
        state["route_history"].append(decision.route.value)
        state["current_agent"] = decision.route.value
        return fuzz_runs, decision, list(state["route_history"]), state
    pytest.fail("fake agent did not terminate within 20 iterations")


def test_zero_progress_terminates_within_two_fuzz_runs(
    with_planner: Supervisor,
    without_planner: Supervisor,
) -> None:
    injected_runs, injected_decision, injected_history, _ = _run_fake_agent(with_planner)
    legacy_runs, legacy_decision, legacy_history, _ = _run_fake_agent(without_planner)

    # The injected planner may append exactly one extra FUZZ round (2 total).
    assert injected_runs == 2
    assert injected_history.count(AgentRoute.FUZZ.value) == 2
    assert len(injected_history) <= 15
    assert injected_decision.route is AgentRoute.VERIFICATION
    assert injected_decision.metadata["observation_termination"] == "observation_no_progress"

    # Default None preserves the legacy single FUZZ round.
    assert legacy_runs == 1
    assert legacy_history.count(AgentRoute.FUZZ.value) == 1
    assert legacy_decision.route is AgentRoute.VERIFICATION
    assert legacy_decision.metadata == {}


def test_step_limit_still_applies() -> None:
    planner = ObservationLoopPlanner(max_agent_steps=15)
    supervisor = Supervisor(available_routes=ALL_ROUTES, observation_planner=planner)
    task = _task()
    context = _context()

    near_limit = _state()
    near_limit["current_agent"] = AgentRoute.FUZZ.value
    near_limit["route_history"] = ["planner", "fuzz"] + ["verification"] * 10  # 12
    near_limit["messages"] = [_message(1)]

    decision = supervisor.decide(task, context, near_limit)
    assert len(near_limit["route_history"]) + 4 > 15
    assert decision.route is AgentRoute.VERIFICATION
    assert decision.metadata["observation_termination"] == "observation_no_progress"

    at_margin = _state()
    at_margin["current_agent"] = AgentRoute.FUZZ.value
    at_margin["route_history"] = ["planner", "fuzz"] + ["verification"] * 9  # 11
    at_margin["messages"] = [_message(1)]

    decision = supervisor.decide(task, context, at_margin)
    assert len(at_margin["route_history"]) + 4 <= 15
    assert decision.route is AgentRoute.FUZZ


@pytest.mark.parametrize("progress_state", ["stalled", "regressed", "blocked", "degraded"])
def test_no_append_progress_states(progress_state: str) -> None:
    planner = ObservationLoopPlanner()
    task = _task()
    context = _context()
    state = _state()
    state["messages"] = [_message(1)]
    ledger = collect_observations(task, context, state)
    plan = planner.plan(task, context, state)
    fuzz_target = next(
        target for target in plan.targets if target.action in _FUZZ_ACTIONS
    )
    verdict = ProgressVerdict(
        state=progress_state,
        previous_digest=None,
        ledger_digest=ledger.digest,
        satisfied_target_ids=(),
        reason=progress_state,
    )

    route, termination = planner._route(fuzz_target, ledger, verdict, None, 3)

    assert route is AgentRoute.VERIFICATION
    assert termination == "observation_no_progress"


@pytest.mark.parametrize(
    ("kind", "expected_suppression"),
    [
        ("budget", None),
        ("authorization", "fuzz_not_authorized"),
        ("availability", "fuzz_route_unavailable"),
    ],
)
def test_budget_authorization_or_availability_never_appends(
    kind: str,
    expected_suppression: str | None,
) -> None:
    state = _state()
    state["current_agent"] = AgentRoute.FUZZ.value
    state["route_history"] = ["planner", "fuzz"]
    state["messages"] = [_message(1)]

    if kind == "budget":
        context = AnalysisContext(
            task=_task(),
            metadata={
                "task_budget": {
                    "status": "exhausted",
                    "remaining_task_budget_seconds": 0,
                },
            },
        )
        plan = ObservationLoopPlanner().plan(_task(), context, state)
        assert plan.route is AgentRoute.VERIFICATION
        assert plan.termination == "observation_budget_exhausted"
        return

    if kind == "authorization":
        supervisor = Supervisor(
            available_routes=ALL_ROUTES,
            observation_planner=ObservationLoopPlanner(),
        )
        decision = supervisor.decide(_task(mode=None), _context(), state)
    else:
        supervisor = Supervisor(
            available_routes=ALL_ROUTES - {"fuzz"},
            observation_planner=ObservationLoopPlanner(),
        )
        decision = supervisor.decide(_task(mode="research"), _context(), state)

    assert decision.route is AgentRoute.VERIFICATION
    assert decision.metadata["observation_suppressed"] == expected_suppression
