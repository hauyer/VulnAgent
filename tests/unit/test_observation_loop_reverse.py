"""AUD-16 T8: "not proven" must never collapse into "proven no gap".

Missing observation, an unmeasured coverage rate and an undetermined input-reach
state must all stop at VERIFICATION with an explanatory termination code.  They
may never produce a ``no_gap`` target, which is reserved for a fully measured
observation where no further action is needed.
"""

from __future__ import annotations

import copy
from datetime import datetime, timezone

import pytest

from vulnagent.agent_runtime.evidence_gap import EvidenceGapKind
from vulnagent.agent_runtime.observation_loop import ObservationLoopPlanner
from vulnagent.agent_runtime.router import AgentRoute
from vulnagent.agent_runtime.supervisor import Supervisor
from vulnagent.contracts import (
    AgentMessage,
    AgentMessageType,
    AnalysisContext,
    Target,
    TargetType,
    Task,
)

BASE_TIME = datetime(2026, 11, 4, 10, 0, tzinfo=timezone.utc)
ALL_ROUTES = {"planner", "source_analysis", "fuzz", "verification", "reviewer", "report", "finish"}


def _task() -> Task:
    return Task(
        task_id="task-1",
        target=Target(
            target_id="target-1",
            path="benchmark/01",
            target_type=TargetType.PROJECT,
            metadata={"analysis_mode": "research"},
        ),
    )


def _context(*, evidence_audit: dict[str, object] | None = None) -> AnalysisContext:
    metadata: dict[str, object] = {
        "task_budget": {
            "status": "available",
            "remaining_task_budget_seconds": 300,
        },
    }
    if evidence_audit is not None:
        metadata["evidence_audit"] = evidence_audit
    return AnalysisContext(task=_task(), metadata=metadata)


def _layers(rate: float | None, *, initial: float | None = None) -> dict[str, object]:
    layers: dict[str, object] = {
        "status": "ok",
        "target_coverage_rate": rate,
        "target_effectively_tested": True,
        "reachable_not_observed": ["f1", "f2"] if not rate else [],
        "counts": {"dynamic_observed": 1 if rate else 0},
    }
    if initial is not None:
        layers["coverage_layers_initial"] = {"target_coverage_rate": initial}
    return layers


def _payload(
    *,
    layers: dict[str, object] | None = None,
    crashes: int = 0,
    clusters: int = 0,
    input_reach: str = "reached",
) -> dict[str, object]:
    return {
        "task_id": "task-1",
        "target_id": "target-1",
        "executed": True,
        "crashes": crashes,
        "metadata": {
            "run_id": "run-1",
            "stages": {
                "coverage_layers": layers if layers is not None else _layers(0.0),
                "crash_clustering": {"total": crashes, "clusters": clusters},
                "harness_validity": {
                    "build_valid": True,
                    "preconditions_ok": True,
                    "input_reach_state": input_reach,
                    "type_origin": "ok",
                    "smoke": "smoke_ok",
                },
            },
        },
    }


def _message(payload: dict[str, object]) -> AgentMessage:
    return AgentMessage(
        message_id="message-1",
        task_id="task-1",
        sender="FuzzAgent",
        message_type=AgentMessageType.FUZZ_RESULT,
        payload=payload,
        created_at=BASE_TIME,
    )


def _plan(
    payload: dict[str, object] | None = None,
    *,
    evidence_audit: dict[str, object] | None = None,
):
    state = {
        "route_history": [],
        "messages": [_message(payload)] if payload is not None else [],
    }
    return ObservationLoopPlanner().plan(_task(), _context(evidence_audit=evidence_audit), state)


def _has_no_gap(plan) -> bool:
    return any(target.gap_kind is EvidenceGapKind.NO_GAP for target in plan.targets)


def test_missing_observation_never_yields_no_gap() -> None:
    plan = _plan(None)

    assert not _has_no_gap(plan)
    assert plan.route is AgentRoute.VERIFICATION
    assert plan.termination == "observation_unavailable"


def test_coverage_none_never_yields_no_gap() -> None:
    # coverage.status is "ok" but the rate is null: measured frame, unmeasured value.
    plan = _plan(_payload(layers=_layers(None)))

    assert not _has_no_gap(plan)
    assert plan.route is AgentRoute.VERIFICATION
    assert plan.termination == "observation_coverage_unmeasured"
    assert plan.targets[0].gap_kind is EvidenceGapKind.COVERAGE_UNMEASURED


def test_undetermined_input_reach_never_yields_no_gap() -> None:
    plan = _plan(_payload(input_reach="undetermined"))

    assert not _has_no_gap(plan)
    assert plan.route is AgentRoute.VERIFICATION
    assert plan.termination == "observation_input_reach_unproven"
    assert plan.targets[0].gap_kind is EvidenceGapKind.INPUT_REACH_UNPROVEN


def test_unproven_and_proven_no_gap_are_distinct_outputs() -> None:
    unproven = _plan(_payload(layers=_layers(None)))
    proven = _plan(
        _payload(
            layers=_layers(0.5, initial=0.4),
            crashes=2,
            clusters=1,
        ),
        evidence_audit={
            "evidence_grade": "complete",
            "missing": [],
            "mismatch": [],
            "undetermined": [],
        },
    )

    assert unproven.termination is not None
    assert unproven.targets[0].gap_kind is not EvidenceGapKind.NO_GAP
    assert _has_no_gap(proven)
    assert proven.targets[0].gap_kind is EvidenceGapKind.NO_GAP
    assert proven.termination is None

    unproven_public = unproven.to_public_dict()
    proven_public = proven.to_public_dict()
    assert unproven_public["targets"][0]["gap_kind"] != proven_public["targets"][0]["gap_kind"]
    assert unproven_public["termination_reason"] != proven_public["termination_reason"]


@pytest.mark.parametrize(
    ("stage_key", "field"),
    [
        ("coverage_layers", "status"),
        ("crash_clustering", "total"),
        ("harness_validity", "build_valid"),
        ("harness_validity", "smoke"),
        ("harness_validity", "input_reach_state"),
    ],
)
def test_no_gap_requires_every_required_observation(stage_key: str, field: str) -> None:
    payload = _payload(layers=_layers(0.5, initial=0.4), crashes=2, clusters=1)
    broken = copy.deepcopy(payload)
    del broken["metadata"]["stages"][stage_key][field]
    if stage_key == "crash_clustering" and field == "total":
        # Even the supported top-level fallback must be absent for this case to
        # count as a genuinely missing required observation.
        del broken["crashes"]

    plan = _plan(
        broken,
        evidence_audit={
            "evidence_grade": "complete",
            "missing": [],
            "mismatch": [],
            "undetermined": [],
        },
    )

    assert not _has_no_gap(plan)
    assert plan.route is AgentRoute.VERIFICATION
    assert plan.termination is not None


def test_unproven_still_routes_through_verification() -> None:
    supervisor = Supervisor(
        available_routes=ALL_ROUTES,
        observation_planner=ObservationLoopPlanner(),
    )
    state = {
        "route_history": ["planner", "fuzz"],
        "current_agent": AgentRoute.FUZZ.value,
        "messages": [_message(_payload(layers=_layers(None)))],
    }
    decision = supervisor.decide(_task(), _context(), state)

    assert decision.route is AgentRoute.VERIFICATION
    assert decision.metadata["observation_termination"] == "observation_coverage_unmeasured"
    assert decision.metadata["observation_loop"]["targets"][0]["gap_kind"] != "no_gap"
