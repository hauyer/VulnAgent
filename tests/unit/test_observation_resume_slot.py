"""AUD-16 T10: the checkpoint must round-trip the ``observation`` slot.

Crash scenario used here is real: a research task runs through PLANNER ->
FUZZ -> VERIFICATION on the mock profile, the runtime commits the
``ready`` VERIFICATION checkpoint (which carries the Supervisor's
``ObservationPlan``), and the process dies on the next Supervisor decision.
The crash is a ``BaseException`` so it escapes the orchestrator's
``except Exception`` handling exactly as a killed process would.

Resume then goes through the real ``Orchestrator._prepare_resume`` path that
previously rebuilt ``RuntimeState`` without the ``observation`` key.
"""

from __future__ import annotations

import pytest

from vulnagent.agent_runtime.evidence_gap import EvidenceGapKind
from vulnagent.agent_runtime.observation_loop import ObservationLoopPlanner
from vulnagent.agent_runtime.router import AgentRoute
from vulnagent.bootstrap import build_mock_application
from vulnagent.contracts import Target, TargetType, Task


class SimulatedProcessCrash(BaseException):
    """Escapes ``except Exception`` like a process that died mid-run."""


def _task(services, workspace) -> Task:
    return services.task_manager.create_task(
        Target(
            target_id="resume-target",
            path=str(workspace),
            target_type=TargetType.PROJECT,
            metadata={"analysis_mode": "research", "admitted": True},
        )
    )


async def _crash(services, monkeypatch, task) -> dict[str, object]:
    """Run until the ready VERIFICATION boundary, then die.

    The crash point is immediately *after* the durable ``ready`` checkpoint
    is committed: the persistence wrapper delegates to the real persister and
    then raises a ``BaseException``.  The runtime checkpoint identity is not
    touched because the runtime object itself is not part of its fingerprint.
    """

    runtime = services.runtime
    original_persist = runtime._persist_runtime_checkpoint

    def crash_after_commit(context_arg, state_arg, *, phase, route):
        original_persist(context_arg, state_arg, phase=phase, route=route)
        if phase == "ready" and route is AgentRoute.VERIFICATION:
            raise SimulatedProcessCrash("process died after the VERIFICATION turn")

    monkeypatch.setattr(runtime, "_persist_runtime_checkpoint", crash_after_commit)

    with pytest.raises(SimulatedProcessCrash):
        await services.orchestrator.run(task.task_id)

    context = services.context_repository.get_context(task.task_id)
    checkpoint = context.metadata["runtime_checkpoint"]
    assert checkpoint["phase"] == "ready"
    assert checkpoint["route"] == "verification"
    assert checkpoint["observation"] is not None
    return checkpoint


async def test_resume_backfills_observation_slot(monkeypatch, tmp_path) -> None:
    services = build_mock_application()
    task = _task(services, tmp_path)
    checkpoint = await _crash(services, monkeypatch, task)

    crashed_observation = checkpoint["observation"]
    digest_before = crashed_observation["ledger_digest"]
    target_ids_before = [item["target_id"] for item in crashed_observation["targets"]]
    assert crashed_observation["termination_reason"] is not None

    stored_task = services.task_manager.get_task(task.task_id)
    assert not services.orchestrator.state_manager.is_terminal(stored_task.status)

    resumed_context, state, recovered, recovery_mode = (
        await services.orchestrator._prepare_resume(stored_task)
    )

    assert recovered is None
    assert recovery_mode == "ready_agent_boundary"
    assert state["observation"] == crashed_observation
    assert state["observation"]["ledger_digest"] == digest_before
    assert [item["target_id"] for item in state["observation"]["targets"]] == (
        target_ids_before
    )

    replay = ObservationLoopPlanner().plan(stored_task, resumed_context, state)
    assert replay.ledger_digest == digest_before
    assert [target.target_id for target in replay.targets] == target_ids_before


async def test_old_checkpoint_without_observation_key_still_resumes(
    monkeypatch, tmp_path
) -> None:
    services = build_mock_application()
    task = _task(services, tmp_path)
    await _crash(services, monkeypatch, task)

    legacy = services.context_repository.get_context(task.task_id)
    del legacy.metadata["runtime_checkpoint"]["observation"]
    services.context_repository.save_context(legacy)

    stored_task = services.task_manager.get_task(task.task_id)
    resumed_context, state, recovered, recovery_mode = (
        await services.orchestrator._prepare_resume(stored_task)
    )

    assert recovered is None
    assert recovery_mode == "ready_agent_boundary"
    assert state.get("observation") is None

    # A missing slot must never be read as "observations satisfied".
    plan = ObservationLoopPlanner().plan(stored_task, resumed_context, state)
    assert plan.targets
    assert plan.targets[0].gap_kind is not EvidenceGapKind.NO_GAP


async def test_resume_does_not_change_route_or_termination(monkeypatch, tmp_path) -> None:
    services = build_mock_application()
    task = _task(services, tmp_path)
    await _crash(services, monkeypatch, task)

    stored_task = services.task_manager.get_task(task.task_id)
    resumed_context, state_with, _, _ = (
        await services.orchestrator._prepare_resume(stored_task)
    )

    state_without = dict(state_with)
    state_without["observation"] = None

    supervisor = services.runtime.supervisor
    with_decision = supervisor.decide(stored_task, resumed_context, state_with)
    without_decision = supervisor.decide(stored_task, resumed_context, state_without)

    assert with_decision.route is without_decision.route
    assert with_decision.reason == without_decision.reason
    assert (
        with_decision.metadata.get("observation_termination")
        == without_decision.metadata.get("observation_termination")
    )
