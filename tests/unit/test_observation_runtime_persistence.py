"""AUD-16 T5: observation slot persistence, termination codes and request channel."""

from __future__ import annotations

import inspect
import json
from datetime import datetime, timezone
from typing import get_type_hints

from vulnagent.agent_runtime.observation_loop import (
    ObservationLoopPlanner,
    TERMINATION_DETAILS,
)
from vulnagent.agent_runtime.router import AgentRoute, RouteDecision
from vulnagent.agent_runtime.runtime import AgentRuntime
from vulnagent.agent_runtime.state import RuntimeState, initial_runtime_state
from vulnagent.cases.case_ledger import (
    ROOTCAUSE_INDEPENDENT,
    REVIEW_CONFIRMED,
    CaseEntry,
    evaluate_course_eligibility,
)
from vulnagent.contracts import (
    AgentMessage,
    AgentMessageType,
    AnalysisContext,
    Target,
    TargetType,
    Task,
    VulnerabilityCandidate,
    VulnerabilityStatus,
)

BASE_TIME = datetime(2026, 11, 4, 9, 0, tzinfo=timezone.utc)


def _task() -> Task:
    return Task(
        task_id="task-1",
        target=Target(
            target_id="target-1",
            path="benchmark/01",
            target_type=TargetType.PROJECT,
            metadata={"analysis_mode": "research", "admitted": True},
        ),
    )


def _message() -> AgentMessage:
    return AgentMessage(
        message_id="message-1",
        task_id="task-1",
        sender="FuzzAgent",
        message_type=AgentMessageType.FUZZ_RESULT,
        payload={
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
        },
        created_at=BASE_TIME,
    )


def _context() -> AnalysisContext:
    return AnalysisContext(
        task=_task(),
        messages=[_message()],
        metadata={
            "task_budget": {
                "status": "available",
                "remaining_task_budget_seconds": 300,
            },
        },
    )


def _state() -> dict[str, object]:
    state = dict(initial_runtime_state("task-1"))
    state["messages"] = [_message()]
    state["current_agent"] = "fuzz"
    state["route_history"] = ["planner", "fuzz"]
    return state


OLD_CHECKPOINT = {
    "task_id": "task-1",
    "current_agent": "fuzz",
    "next_agent": None,
    "step_count": 3,
    "route_history": ["planner", "fuzz"],
    "messages": [],
    "pending_actions": [],
    "completed_agents": ["planner", "fuzz"],
    "runtime_metadata": {"termination_reason": "workflow complete"},
}


class _FakeRuntime:
    _context_checkpoint = None


def test_old_checkpoint_without_observation_slot_is_compatible() -> None:
    restored = RuntimeState(**OLD_CHECKPOINT)

    assert restored.get("observation") is None
    assert "observation" in get_type_hints(RuntimeState)
    assert initial_runtime_state("task-1")["observation"] is None


def test_record_observation_plan_sets_code_detail_and_context_cache() -> None:
    code = "observation_coverage_unmeasured"
    plan = {
        "schema": "observation-loop/1",
        "round": 1,
        "ledger_digest": "sha-1",
        "targets": [],
        "route": "verification",
        "termination_reason": code,
        "termination_detail": TERMINATION_DETAILS[code],
        "degraded": False,
        "degraded_reason": "",
        "progress": {},
        "next_target": None,
    }
    decision = RouteDecision(
        AgentRoute.VERIFICATION,
        f"observation_loop:{code}",
        metadata={
            "observation_loop": plan,
            "observation_termination": code,
        },
    )
    metadata: dict[str, object] = {}
    context = _context()

    AgentRuntime._record_observation_plan(metadata, context, decision)

    assert metadata["termination_code"] == code
    assert metadata["termination_reason"] == code
    assert metadata["termination_detail"] == TERMINATION_DETAILS[code]
    assert metadata["observation_loop"] == plan
    assert context.metadata["observation_loop"] == plan


def test_request_carries_target_only_for_fuzz() -> None:
    plan = {"next_target": {"target_id": "target-1", "gap_kind": "coverage_plateau"}}
    context = _context()
    context.metadata["observation_loop"] = plan

    fuzz = AgentRuntime._request_message(
        "task-1", AgentRoute.FUZZ, "FuzzAgent", context,
    )
    verification = AgentRuntime._request_message(
        "task-1", AgentRoute.VERIFICATION, "VerificationAgent", context,
    )

    assert fuzz.payload["observation_target"] == plan["next_target"]
    assert "observation_target" not in verification.payload


def test_checkpoint_roundtrip_preserves_observation_and_replays_same_plan() -> None:
    planner = ObservationLoopPlanner()
    task = _task()
    context = _context()
    state = _state()

    first = planner.plan(task, context, state)
    second = planner.plan(task, context, state)
    assert first.ledger_digest == second.ledger_digest

    state["observation"] = first.to_public_dict()
    AgentRuntime._persist_runtime_checkpoint(
        _FakeRuntime(), context, state, phase="in_progress", route=AgentRoute.FUZZ,
    )
    payload = context.metadata["runtime_checkpoint"]
    wire = json.loads(json.dumps(payload))
    assert wire["observation"] == state["observation"]

    restored = RuntimeState(
        task_id=wire["task_id"],
        current_agent=wire["current_agent"],
        next_agent=None,
        step_count=wire["step_count"],
        route_history=list(wire["route_history"]),
        messages=list(context.messages),
        pending_actions=list(wire["pending_actions"]),
        completed_agents=list(wire["completed_agents"]),
        runtime_metadata=dict(wire["runtime_metadata"]),
        observation=wire["observation"],
    )

    replay = planner.plan(task, context, restored)

    assert replay.to_public_dict() == first.to_public_dict()
    assert replay.ledger_digest == first.ledger_digest
    assert [target.target_id for target in replay.targets] == [
        target.target_id for target in first.targets
    ]
    assert restored["observation"]["ledger_digest"] == first.ledger_digest


def test_termination_code_does_not_change_eligibility_or_verdict() -> None:
    entry = CaseEntry(
        case_id="c1",
        project="libarchive",
        commit="6f1f0e5",
        root_cause_key="libarchive:rar5:out_of_bounds",
        cwe="CWE-125",
        severity="high",
        source="known_disclosure",
        input_sha256="a" * 64,
        verification_run_id="verify-1",
        review_status=REVIEW_CONFIRMED,
        root_cause_independence=ROOTCAUSE_INDEPENDENT,
        severity_basis="attacker-controlled archive reaches parser bounds",
        harm_statement="out-of-bounds read in RAR5 parser",
        raw_artifacts_verified=True,
    )
    candidate = VulnerabilityCandidate(
        vulnerability_id="vuln-1",
        task_id="task-1",
        title="RAR5 out-of-bounds read",
        vulnerability_type="out_of_bounds_read",
        description="parser reads beyond buffer",
        target_id="target-1",
        source_agent="fuzz",
        confidence=0.8,
        status=VulnerabilityStatus.CANDIDATE,
    )
    before_decision = evaluate_course_eligibility(entry)
    before_candidate = candidate.model_dump()

    task = _task()
    task.target.metadata["termination"] = {
        "termination_code": "observation_coverage_unmeasured",
    }

    assert evaluate_course_eligibility(entry) == before_decision
    assert candidate.model_dump() == before_candidate
    assert candidate.status is VulnerabilityStatus.CANDIDATE
    assert "termination_code" not in CaseEntry.__dataclass_fields__
    assert list(inspect.signature(evaluate_course_eligibility).parameters) == ["entry"]
