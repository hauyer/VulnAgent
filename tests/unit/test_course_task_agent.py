from __future__ import annotations

import asyncio
import hashlib
from pathlib import Path

from vulnagent.agents.course_task_agent import CourseTaskAgent
from vulnagent.contracts import (
    AnalysisContext,
    ArtifactRef,
    CourseEvaluationState,
    CourseExecutionState,
    CourseTaskExecutionResult,
    EvidenceType,
    Target,
    TargetType,
    Task,
)


def _task(*, authorized: bool = True, output_dir: Path | None = None) -> Task:
    return Task(
        task_id="task-course-unit",
        target=Target(
            target_id="target-course-unit",
            path="unused",
            target_type=TargetType.PROJECT,
            metadata={
                "analysis_mode": "course_task",
                "course_execution_authorized": authorized,
                "course_task": {
                    "dataset": "vulngym",
                    "task_key": "case-1",
                    "output_dir": str(output_dir) if output_dir else None,
                },
            },
        ),
    )


class _Executor:
    def __init__(self, result=None):
        self.calls = 0
        self.result = result

    async def execute(self, task):
        self.calls += 1
        return self.result


def test_course_task_agent_publishes_separate_course_evidence(tmp_path: Path) -> None:
    root = tmp_path / "runs"
    root.mkdir()
    task_root = root / "task-course-unit" / "vulngym"
    task_root.mkdir(parents=True)
    manifest = task_root / "manifest.json"
    manifest.write_text('{"course":"vulngym"}\n', encoding="utf-8")
    digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
    result = CourseTaskExecutionResult(
        task_id="task-course-unit",
        target_id="target-course-unit",
        dataset="vulngym",
        task_key="case-1",
        run_id="run-course-unit",
        execution_state=CourseExecutionState.COMPLETED,
        evaluation_state=CourseEvaluationState.UNAVAILABLE,
        summary={"finding_count": 2},
        artifacts=[ArtifactRef(
            artifact_id="manifest",
            sha256=digest,
            size_bytes=manifest.stat().st_size,
            path=str(manifest),
            producer="fake",
        )],
    )
    executor = _Executor(result)
    task = _task(output_dir=root)
    agent_result = asyncio.run(CourseTaskAgent(executor).run(
        task, AnalysisContext(task=task),
    ))

    assert executor.calls == 1
    assert agent_result.findings == []
    assert agent_result.verifications == []
    assert len(agent_result.evidence) == 1
    evidence = agent_result.evidence[0]
    assert evidence.evidence_type is EvidenceType.TOOL_RESULT
    assert evidence.source == "course_task_execution"
    assert evidence.artifact_path == str(manifest)
    assert evidence.data["course_task_result"]["evaluation_state"] == "unavailable"
    assert agent_result.messages[0].message_type.value == "tool_result"


def test_course_task_agent_blocks_without_explicit_authorization() -> None:
    executor = _Executor()
    task = _task(authorized=False)
    result = asyncio.run(CourseTaskAgent(executor).run(
        task, AnalysisContext(task=task),
    ))

    assert executor.calls == 0
    outcome = result.evidence[0].data["course_task_result"]
    assert outcome["execution_state"] == "blocked"
    assert outcome["reason_code"] == "course_execution_not_authorized"
    assert outcome["summary"] == {"target_invoked": False, "model_invoked": False}


def test_course_task_agent_blocks_exploitgym_before_runner_or_model():
    executor = _Executor()
    task = _task()
    task.target.metadata["course_task"].update({
        "dataset": "exploitgym",
        "task_key": "03-exploitgym",
    })
    result = asyncio.run(CourseTaskAgent(executor).run(
        task, AnalysisContext(task=task),
    ))

    assert executor.calls == 0
    outcome = result.evidence[0].data["course_task_result"]
    assert outcome["execution_state"] == "blocked"
    assert outcome["reason_code"] == "dataset_execution_scope_not_admitted"
    assert outcome["summary"] == {"target_invoked": False, "model_invoked": False}


def test_course_task_agent_rejects_artifact_hash_mismatch(tmp_path: Path) -> None:
    root = tmp_path / "runs"
    root.mkdir()
    task_root = root / "task-course-unit" / "vulngym"
    task_root.mkdir(parents=True)
    artifact = task_root / "manifest.json"
    artifact.write_text("original", encoding="utf-8")
    result = CourseTaskExecutionResult(
        task_id="task-course-unit",
        target_id="target-course-unit",
        dataset="vulngym",
        task_key="case-1",
        execution_state=CourseExecutionState.COMPLETED,
        artifacts=[ArtifactRef(
            artifact_id="manifest",
            sha256="0" * 64,
            path=str(artifact),
            producer="fake",
        )],
    )
    task = _task(output_dir=root)
    agent_result = asyncio.run(CourseTaskAgent(_Executor(result)).run(
        task, AnalysisContext(task=task),
    ))

    outcome = agent_result.evidence[0].data["course_task_result"]
    assert outcome["execution_state"] == "error"
    assert outcome["reason_code"] == "artifact_hash_mismatch"
    assert outcome["artifacts"] == []


def test_course_task_agent_rejects_artifact_from_another_task_root(tmp_path: Path) -> None:
    root = tmp_path / "runs"
    foreign_root = root / "task-another-task" / "vulngym"
    foreign_root.mkdir(parents=True)
    artifact = foreign_root / "manifest.json"
    artifact.write_text("foreign", encoding="utf-8")
    digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
    result = CourseTaskExecutionResult(
        task_id="task-course-unit",
        target_id="target-course-unit",
        dataset="vulngym",
        task_key="case-1",
        execution_state=CourseExecutionState.COMPLETED,
        artifacts=[ArtifactRef(
            artifact_id="manifest",
            sha256=digest,
            path=str(artifact),
            producer="fake",
        )],
    )
    task = _task(output_dir=root)
    agent_result = asyncio.run(CourseTaskAgent(_Executor(result)).run(
        task, AnalysisContext(task=task),
    ))

    outcome = agent_result.evidence[0].data["course_task_result"]
    assert outcome["execution_state"] == "error"
    assert outcome["reason_code"] == "artifact_task_root_invalid"
    assert outcome["artifacts"] == []
