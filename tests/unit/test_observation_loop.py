"""AUD-16 T3: rule-based observation -> next-round target planning."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from vulnagent.agent_runtime.evidence_gap import EvidenceGapKind, PlannedAction
from vulnagent.agent_runtime.fact_graph import (
    FactKind,
    FactNode,
    LayeredFactGraph,
)
from vulnagent.agent_runtime.observation import (
    ObservationState,
    collect_observations,
)
from vulnagent.agent_runtime.observation_loop import (
    MAX_EXTRA_ROUNDS,
    ObservationLoopPlanner,
    TERMINATION_DETAILS,
)
from vulnagent.agent_runtime.router import AgentRoute
from vulnagent.agent_runtime.state import initial_runtime_state
from vulnagent.contracts import (
    AgentMessage,
    AgentMessageType,
    AnalysisContext,
    Target,
    TargetType,
    Task,
)

BASE_TIME = datetime(2026, 11, 4, 9, 0, tzinfo=timezone.utc)


def _task(mode: str = "research", *, admitted: bool = True) -> Task:
    return Task(
        task_id="task-1",
        target=Target(
            target_id="target-1",
            path="benchmark/01",
            target_type=TargetType.PROJECT,
            metadata={"analysis_mode": mode, "admitted": admitted},
        ),
    )


def _context(
    *,
    metadata: dict[str, object] | None = None,
) -> AnalysisContext:
    base: dict[str, object] = {
        "task_budget": {"status": "available", "remaining_task_budget_seconds": 300},
    }
    base.update(metadata or {})
    return AnalysisContext(task=_task(), metadata=base)


def _state(messages: list[AgentMessage]) -> dict[str, object]:
    state = dict(initial_runtime_state("task-1"))
    state["messages"] = messages
    state["current_agent"] = "fuzz"
    state["route_history"] = ["planner", "fuzz"]
    return state


def _message(
    payload: dict[str, object],
    *,
    message_id: str = "message-1",
    created_at: datetime = BASE_TIME,
) -> AgentMessage:
    return AgentMessage(
        message_id=message_id,
        task_id="task-1",
        sender="FuzzAgent",
        message_type=AgentMessageType.FUZZ_RESULT,
        payload=payload,
        created_at=created_at,
    )


def _layers(
    rate: float | None,
    *,
    status: str = "ok",
    effectively_tested: bool = True,
) -> dict[str, object]:
    return {
        "status": status,
        "target_coverage_rate": rate,
        "target_effectively_tested": effectively_tested,
        "reachable_not_observed": ["f1", "f2"],
        "counts": {"dynamic_observed": 0},
    }


def _harness(**overrides) -> dict[str, object]:
    value = {
        "build_valid": True,
        "preconditions_ok": True,
        "input_reach_state": "reached",
        "type_origin": "ok",
        "smoke": "smoke_ok",
    }
    value.update(overrides)
    return value


HEALTHY_CRASH = {"total": 0, "clusters": 0}


def _research_payload(
    *,
    layers: dict[str, object] | None = None,
    initial: dict[str, object] | None = None,
    crash: dict[str, object] | None = None,
    harness: dict[str, object] | None = None,
    crashes: int = 0,
    coverage: float | None = None,
    run_id: str = "run-1",
) -> dict[str, object]:
    stages: dict[str, object] = {}
    if layers is not None:
        stages["coverage_layers"] = layers
    if initial is not None:
        stages["coverage_layers_initial"] = initial
    if crash is not None:
        stages["crash_clustering"] = crash
    if harness is not None:
        stages["harness_validity"] = harness
    return {
        "task_id": "task-1",
        "target_id": "target-1",
        "executed": True,
        "crashes": crashes,
        "coverage": coverage,
        "metadata": {"stages": stages, "run_id": run_id},
    }


def _healthy(
    *,
    layers: dict[str, object] | None = None,
    initial: dict[str, object] | None = None,
    harness: dict[str, object] | None = None,
    run_id: str = "run-1",
) -> dict[str, object]:
    return _research_payload(
        layers=_layers(0.5) if layers is None else layers,
        initial=_layers(0.4) if initial is None else initial,
        crash=HEALTHY_CRASH,
        harness=_harness() if harness is None else harness,
        run_id=run_id,
    )


def _plan(payload: dict[str, object], context: AnalysisContext | None = None):
    return ObservationLoopPlanner().plan(
        _task(),
        context or _context(),
        _state([_message(payload)]),
    )


# ---------------------------------------------------------------------------
# A1: zero coverage must change the input strategy, never repeat it
# ---------------------------------------------------------------------------

def test_zero_coverage_plateau_changes_strategy():
    plan = _plan(
        _research_payload(
            layers=_layers(0.0),
            crash=HEALTHY_CRASH,
            harness=_harness(),
        ),
    )
    top = plan.targets[0]
    assert top.gap_kind is EvidenceGapKind.COVERAGE_PLATEAU
    assert top.action in {PlannedAction.BOUNDED_FUZZ, PlannedAction.CHANGE_INPUT_STRATEGY}
    assert top.parameters["functions"] == ["f1", "f2"]
    assert top.parameters["strategy_delta"]
    assert top.parameters["previous_config_signature"] != top.parameters["next_config_signature"]
    assert plan.route is AgentRoute.FUZZ
    assert plan.termination is None
    assert len({target.target_id for target in plan.targets}) == len(plan.targets)
    for target in plan.targets:
        if target.action in {PlannedAction.BOUNDED_FUZZ, PlannedAction.CHANGE_INPUT_STRATEGY}:
            assert target.parameters["previous_config_signature"] != target.parameters["next_config_signature"]


def test_positive_coverage_delta_is_not_a_plateau():
    plan = _plan(_healthy())
    assert all(
        target.gap_kind is not EvidenceGapKind.COVERAGE_PLATEAU
        for target in plan.targets
    )


# ---------------------------------------------------------------------------
# A2: incomplete/unknown evidence audit yields concrete items
# ---------------------------------------------------------------------------

def test_incomplete_audit_produces_concrete_items():
    context = _context(
        metadata={
            "evidence_audit": {
                "evidence_grade": "incomplete",
                "missing": ["run_identity"],
            },
        },
    )
    plan = _plan(_healthy(), context)
    incomplete = [
        target for target in plan.targets
        if target.gap_kind is EvidenceGapKind.EVIDENCE_INCOMPLETE
    ]
    assert incomplete
    assert incomplete[0].action is PlannedAction.COLLECT_EVIDENCE
    assert incomplete[0].parameters["items"] == ["run_identity"]
    assert incomplete[0].parameters["grade"] == "incomplete"
    assert plan.route is AgentRoute.VERIFICATION


def test_unknown_audit_undetermined_is_never_no_gap():
    context = _context(
        metadata={
            "evidence_audit": {
                "evidence_grade": "unknown",
                "missing": [],
                "undetermined": ["source_identity"],
            },
        },
    )
    plan = _plan(_healthy(), context)
    matching = [
        target for target in plan.targets
        if target.parameters.get("items") == ["source_identity"]
    ]
    assert matching
    assert matching[0].gap_kind is EvidenceGapKind.EVIDENCE_UNDETERMINED
    assert all(
        target.gap_kind is not EvidenceGapKind.NO_GAP
        for target in plan.targets
    )
    assert plan.progress.state != "improved"


def test_undetermined_input_reach_is_harness_gap_not_success():
    plan = _plan(_healthy(harness=_harness(input_reach_state="undetermined")))
    top = plan.targets[0]
    assert top.gap_kind is EvidenceGapKind.INPUT_REACH_UNPROVEN
    assert top.action is PlannedAction.HARNESS_SELFCHECK
    assert plan.route is AgentRoute.VERIFICATION


# ---------------------------------------------------------------------------
# A3: unparsable observation degrades explicitly
# ---------------------------------------------------------------------------

def test_malformed_coverage_layers_degrades_explicitly():
    planner = ObservationLoopPlanner()
    task = _task()
    context = _context()
    state = _state([_message(_research_payload(
        layers="??", crash=HEALTHY_CRASH, harness=_harness(),
    ))])
    ledger = collect_observations(task, context, state)
    plan = planner.plan(task, context, state)

    assert "coverage_layers:not_mapping" in ledger.extraction_errors
    status = ledger.get("coverage.status")
    assert status is not None
    assert status.state is ObservationState.MALFORMED
    assert plan.degraded is True
    assert plan.degraded_reason == "coverage_layers:not_mapping"
    assert plan.termination == "observation_unavailable"
    assert plan.route is AgentRoute.VERIFICATION
    assert all(
        target.gap_kind is not EvidenceGapKind.NO_GAP
        for target in plan.targets
    )


# ---------------------------------------------------------------------------
# A6: missing observation is never "goal achieved"
# ---------------------------------------------------------------------------

def test_missing_fuzz_message_is_degraded_not_satisfied():
    planner = ObservationLoopPlanner()
    task = _task()
    context = _context()
    state = _state([])
    plan = planner.plan(task, context, state)

    assert plan.degraded is True
    assert plan.targets[0].gap_kind is EvidenceGapKind.OBSERVATION_UNAVAILABLE
    assert plan.targets[0].action is PlannedAction.STOP_UNCERTAIN
    assert plan.route is not AgentRoute.FUZZ
    assert plan.progress.state != "improved"
    assert all(
        target.gap_kind is not EvidenceGapKind.NO_GAP
        for target in plan.targets
    )


def test_unavailable_coverage_is_unmeasured_not_plateau():
    plan = _plan(
        _research_payload(
            layers=_layers(None, status="unavailable"),
            crash=HEALTHY_CRASH,
            harness=_harness(),
        ),
    )
    top = plan.targets[0]
    assert top.gap_kind is EvidenceGapKind.COVERAGE_UNMEASURED
    assert top.action is PlannedAction.COLLECT_COVERAGE
    assert all(
        target.gap_kind not in {EvidenceGapKind.COVERAGE_PLATEAU, EvidenceGapKind.NO_GAP}
        for target in plan.targets
    )


# ---------------------------------------------------------------------------
# A7 / A4-2 / A5: gate authority, budget bound, idempotency
# ---------------------------------------------------------------------------

def test_confused_type_origin_stops_blocked():
    payload = {
        "task_id": "task-1",
        "target_id": "target-1",
        "executed": True,
        "crashes": 0,
        "coverage": 0.4,
        "metadata": {
            "gate": {
                "validity": "invalid",
                "build_valid": True,
                "smoke": "smoke_ok",
                "input_reach_state": "reached",
                "type_origin": "confused",
                "candidates_allowed": False,
                "verdict": "blocked",
                "attribution": "no_crash",
            },
            "stats_complete": True,
            "features": 10,
            "initial_features": 9,
            "run_id": "run-1",
        },
    }
    plan = ObservationLoopPlanner().plan(
        _task("native_fuzz"), _context(), _state([_message(payload)]),
    )
    top = plan.targets[0]
    assert top.action is PlannedAction.STOP_BLOCKED
    assert plan.route is not AgentRoute.FUZZ
    assert not hasattr(plan, "status")
    assert not hasattr(top, "status")


def test_exhausted_budget_never_requests_fuzz():
    context = _context(
        metadata={
            "task_budget": {"status": "exhausted", "remaining_task_budget_seconds": 0},
        },
    )
    plan = _plan(_healthy(), context)
    assert plan.route is not AgentRoute.FUZZ
    assert plan.termination == "observation_budget_exhausted"


def test_plan_is_idempotent_and_order_independent():
    planner = ObservationLoopPlanner()
    task = _task()
    context = _context()
    first = _message(_healthy(run_id="run-1"), message_id="message-1", created_at=BASE_TIME)
    second = _message(
        _healthy(run_id="run-2"), message_id="message-2",
        created_at=BASE_TIME + timedelta(minutes=1),
    )
    one = _state([first])
    two_forward = _state([first, second])
    two_reversed = _state([second, first])

    plan_a = planner.plan(task, context, one)
    plan_b = planner.plan(task, context, one)
    ledger_a = collect_observations(task, context, one)
    ledger_b = collect_observations(task, context, one)
    plan_reversed = planner.plan(task, context, two_reversed)
    plan_forward = planner.plan(task, context, two_forward)

    assert ledger_a.digest == ledger_b.digest
    assert plan_a.ledger_digest == ledger_a.digest
    assert [t.target_id for t in plan_a.targets] == [t.target_id for t in plan_b.targets]
    assert [t.target_id for t in plan_reversed.targets] == [
        t.target_id for t in plan_forward.targets
    ]


def test_extra_round_cap_is_exposed_as_constant():
    assert MAX_EXTRA_ROUNDS == 1


@pytest.mark.parametrize(
    ("code", "payload", "metadata"),
    [
        (
            "observation_harness_blocked",
            _healthy(harness=_harness(build_valid=False)),
            None,
        ),
        (
            "observation_input_reach_unproven",
            _healthy(harness=_harness(input_reach_state="undetermined")),
            None,
        ),
        (
            "observation_evidence_gap",
            _healthy(),
            {
                "evidence_audit": {
                    "evidence_grade": "unknown",
                    "missing": [],
                    "undetermined": ["source_identity"],
                },
            },
        ),
        (
            "observation_coverage_unmeasured",
            _healthy(layers=_layers(None)),
            None,
        ),
    ],
)
def test_new_termination_codes_are_explanatory(
    code: str,
    payload: dict[str, object],
    metadata: dict[str, object] | None,
) -> None:
    plan = _plan(payload, _context(metadata=metadata) if metadata else None)

    assert plan.termination == code
    assert plan.route is AgentRoute.VERIFICATION
    assert plan.termination_detail == TERMINATION_DETAILS[code]
    assert plan.termination_detail.strip()
    assert "observation_" not in plan.termination_detail
    assert plan.to_public_dict()["termination_detail"] == plan.termination_detail


# ---------------------------------------------------------------------------
# FactGraph-driven replanning
# ---------------------------------------------------------------------------


def _fact_graph_context(status: str) -> AnalysisContext:
    graph = LayeredFactGraph()
    graph.upsert_node(FactNode(
        fact_id="hyp:r0:H1",
        kind=FactKind.HYPOTHESIS.value,
        title="H1 OOB @ parser.c:10",
        status=status,
        metadata={"function": "parse_record"},
    ))
    return _context(metadata={"fact_graph": graph.to_dict()})


def test_active_fact_graph_hypothesis_requests_targeted_fuzz_round() -> None:
    plan = _plan(_healthy(), _fact_graph_context("verified_location"))

    top = plan.targets[0]
    assert top.gap_kind is EvidenceGapKind.CRASH_ABSENT
    assert top.action is PlannedAction.CHANGE_INPUT_STRATEGY
    assert top.parameters["target_functions"] == ["parse_record"]
    assert top.parameters["targeted_hypotheses"] == ["hyp:r0:H1"]
    assert plan.route is AgentRoute.FUZZ
    assert plan.termination is None


def test_all_weakened_fact_graph_hypotheses_stop_extra_fuzz() -> None:
    plan = _plan(_healthy(), _fact_graph_context("weakened"))

    top = plan.targets[0]
    assert top.gap_kind is EvidenceGapKind.NO_GAP
    assert top.action is PlannedAction.STOP_UNCERTAIN
    assert top.parameters["weakened_hypothesis_ids"] == ["hyp:r0:H1"]
    assert plan.route is AgentRoute.VERIFICATION
    assert plan.termination == "observation_no_progress"
