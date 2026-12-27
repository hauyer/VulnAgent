"""T6 end-to-end: FuzzAgent forwards ``observation_loop.next_target`` verbatim.

The handoff is wiring only: the target dict the planner publishes must reach
``FuzzRequest.metadata["observation_target"]`` field for field, and a context
without a ``next_target`` must not grow the key at all (not even as ``None``).
No fuzzer, container or model is involved: the engine is a capture stub.
"""

from __future__ import annotations

import pytest

from vulnagent.agent_runtime.evidence_gap import EvidenceGapKind, PlannedAction
from vulnagent.agent_runtime.observation_loop import ObservationTarget
from vulnagent.agents.fuzz_agent import FuzzAgent
from vulnagent.contracts import AnalysisContext, FuzzResult, Target, TargetType, Task


class _CaptureEngine:
    """Records the request and reports a clean non-execution result."""

    def __init__(self) -> None:
        self.requests = []

    async def run(self, request) -> FuzzResult:
        self.requests.append(request)
        return FuzzResult(
            task_id=request.task_id,
            target_id=request.target_id,
            executed=False,
            crashes=0,
            evidence=[],
            metadata={"mock": True, "reason": "capture_only"},
        )


def _target(tmp_path) -> Task:
    target = tmp_path / "target"
    target.mkdir()
    return Task(
        task_id="fuzz-handoff-task",
        target=Target(
            target_id="fuzz-handoff-target",
            path=str(target),
            target_type=TargetType.PROJECT,
            metadata={"fuzz_authorized": True, "analysis_mode": "research"},
        ),
    )


def _observation_target() -> ObservationTarget:
    return ObservationTarget(
        target_id="target-libarchive-rar5",
        priority=6,
        gap_kind=EvidenceGapKind.CRASH_ABSENT,
        action=PlannedAction.CHANGE_INPUT_STRATEGY,
        rationale="no crash observed; change the input strategy",
        parameters={"strategy_delta": {"mutation_strategy": "rotate"}},
        expected={"kind": "number_gt", "key": "crash.total", "value": 0},
        source_observation_ids=("obs-crash-total", "obs-coverage-delta"),
    )


@pytest.mark.asyncio
async def test_next_target_reaches_engine_metadata_field_by_field(tmp_path) -> None:
    task = _target(tmp_path)
    published = _observation_target().to_public_dict()
    context = AnalysisContext(task=task)
    context.metadata["observation_loop"] = {"next_target": published}

    engine = _CaptureEngine()
    await FuzzAgent(engine).run(task, context)

    assert len(engine.requests) == 1
    forwarded = engine.requests[0].metadata["observation_target"]
    assert forwarded == published
    assert list(forwarded) == list(published)
    assert forwarded["target_id"] == "target-libarchive-rar5"
    assert forwarded["action"] == "change_input_strategy"
    assert forwarded["parameters"] == {"strategy_delta": {"mutation_strategy": "rotate"}}
    assert forwarded["source_observation_ids"] == [
        "obs-crash-total", "obs-coverage-delta",
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "loop_metadata",
    [
        None,
        {"termination_code": "no_progress"},
        {"next_target": None},
        {"next_target": {}},
    ],
)
async def test_absent_next_target_does_not_add_the_key(tmp_path, loop_metadata) -> None:
    task = _target(tmp_path)
    context = AnalysisContext(task=task)
    if loop_metadata is not None:
        context.metadata["observation_loop"] = loop_metadata

    engine = _CaptureEngine()
    await FuzzAgent(engine).run(task, context)

    assert len(engine.requests) == 1
    assert "observation_target" not in engine.requests[0].metadata
    assert "observation_target" not in context.metadata
