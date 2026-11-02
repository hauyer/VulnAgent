"""Formal Task stage for explicitly authorized course benchmark runs."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from vulnagent.agents.base import BaseAgent
from vulnagent.contracts import (
    ANALYSIS_MODE_COURSE_TASK,
    ANALYSIS_MODE_KEY,
    AgentMessage,
    AgentMessageType,
    AgentResult,
    AnalysisContext,
    CourseEvaluationState,
    CourseExecutionState,
    CourseTaskExecutionPort,
    CourseTaskExecutionResult,
    Evidence,
    EvidenceType,
    Task,
)
from vulnagent.utils.ids import new_evidence_id, new_message_id


class CourseTaskAgent(BaseAgent):
    """Invoke the injected course adapter and publish its result as Evidence.

    The course evaluator remains a separate dimension from vulnerability
    verification. This Agent never creates findings or changes vulnerability
    status.
    """

    name = "course_task"

    def __init__(self, executor: CourseTaskExecutionPort) -> None:
        self.executor = executor

    def cancel_task(self, task_id: str) -> bool:
        """Forward cancellation only when the injected runner supports it."""
        cancel = getattr(self.executor, "cancel_task", None)
        return bool(cancel(task_id)) if callable(cancel) else False

    async def run(self, task: Task, context: AnalysisContext) -> AgentResult:
        metadata = task.target.metadata if isinstance(task.target.metadata, dict) else {}
        spec = metadata.get("course_task")
        spec = spec if isinstance(spec, dict) else {}
        dataset = str(spec.get("dataset") or "").strip().casefold()
        task_key = str(spec.get("task_key") or "unresolved")[:512]

        if metadata.get(ANALYSIS_MODE_KEY) != ANALYSIS_MODE_COURSE_TASK:
            outcome = self._blocked(task, dataset, task_key, "invalid_task_mode")
        elif metadata.get("course_execution_authorized") is not True:
            outcome = self._blocked(
                task, dataset, task_key, "course_execution_not_authorized",
            )
        elif not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", dataset):
            outcome = self._blocked(task, "unknown", task_key, "invalid_dataset")
        elif dataset == "exploitgym":
            outcome = self._blocked(
                task, dataset, task_key, "dataset_execution_scope_not_admitted",
            )
        else:
            try:
                outcome = await self.executor.execute(task)
                if (
                    outcome.task_id != task.task_id
                    or outcome.target_id != task.target.target_id
                    or outcome.dataset.strip().casefold() != dataset
                ):
                    outcome = self._error(
                        task, dataset, task_key, "result_identity_mismatch",
                    )
                else:
                    outcome = self._verify_artifacts(outcome, spec)
            except Exception as exc:
                if type(exc).__name__ == "CourseTaskAlreadyConsumed":
                    outcome = self._blocked(
                        task, dataset, task_key, "task_already_consumed",
                    )
                else:
                    outcome = self._error(
                        task, dataset, task_key,
                        f"runner_error:{type(exc).__name__}",
                    )

        evidence = Evidence(
            evidence_id=new_evidence_id(),
            task_id=task.task_id,
            evidence_type=EvidenceType.TOOL_RESULT,
            source="course_task_execution",
            description=(
                "Normalized course runner/evaluator outcome. This records the "
                "course task result and does not confirm a vulnerability."
            ),
            artifact_path=next(
                (item.path for item in outcome.artifacts if item.path), None,
            ),
            data={"course_task_result": outcome.model_dump(mode="json")},
            reliability=0.95,
            created_by=self.name,
        )
        message = AgentMessage(
            message_id=new_message_id(),
            task_id=task.task_id,
            sender=self.name,
            message_type=AgentMessageType.TOOL_RESULT,
            payload={"course_task_result": outcome.model_dump(mode="json")},
            evidence_ids=[evidence.evidence_id],
        )
        return AgentResult(
            agent_name=self.name,
            success=outcome.execution_state is not CourseExecutionState.CANCELLED,
            error=(
                "course task cancelled"
                if outcome.execution_state is CourseExecutionState.CANCELLED
                else None
            ),
            messages=[message],
            evidence=[evidence],
        )

    @staticmethod
    def _blocked(
        task: Task, dataset: str, task_key: str, reason_code: str,
    ) -> CourseTaskExecutionResult:
        return CourseTaskExecutionResult(
            task_id=task.task_id,
            target_id=task.target.target_id,
            dataset=dataset or "unknown",
            task_key=task_key or "unresolved",
            execution_state=CourseExecutionState.BLOCKED,
            evaluation_state=CourseEvaluationState.NOT_RUN,
            reason_code=reason_code,
            summary={"target_invoked": False, "model_invoked": False},
        )

    @staticmethod
    def _error(
        task: Task, dataset: str, task_key: str, reason_code: str,
    ) -> CourseTaskExecutionResult:
        return CourseTaskExecutionResult(
            task_id=task.task_id,
            target_id=task.target.target_id,
            dataset=dataset or "unknown",
            task_key=task_key or "unresolved",
            execution_state=CourseExecutionState.ERROR,
            evaluation_state=CourseEvaluationState.NOT_RUN,
            reason_code=reason_code[:128],
            summary={"external_side_effect_state": "unknown"},
        )

    @classmethod
    def _verify_artifacts(
        cls,
        outcome: CourseTaskExecutionResult,
        spec: dict[str, Any],
    ) -> CourseTaskExecutionResult:
        if not outcome.artifacts:
            return outcome
        root_value = spec.get("output_dir")
        if not isinstance(root_value, str) or not root_value.strip():
            return outcome.model_copy(update={
                "execution_state": CourseExecutionState.ERROR,
                "evaluation_state": CourseEvaluationState.NOT_RUN,
                "reason_code": "artifact_root_missing",
                "artifacts": [],
            })
        root_path = Path(root_value)
        if (
            not root_path.is_absolute()
            or any(parent.is_symlink() for parent in (root_path, *root_path.parents))
        ):
            return cls._artifact_error(outcome, "artifact_root_invalid")
        base_root = root_path.resolve(strict=True)
        if not base_root.is_dir():
            return cls._artifact_error(outcome, "artifact_root_invalid")
        if (
            not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", outcome.task_id)
            or not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", outcome.dataset)
        ):
            return cls._artifact_error(outcome, "artifact_identity_invalid")
        root = base_root / outcome.task_id / outcome.dataset
        if (
            any(parent.is_symlink() for parent in (root, *root.parents))
            or not root.is_dir()
        ):
            return cls._artifact_error(outcome, "artifact_task_root_invalid")
        root = root.resolve(strict=True)
        verified = []
        for artifact in outcome.artifacts:
            if not artifact.path or not artifact.sha256:
                return cls._artifact_error(outcome, "artifact_identity_missing")
            path = Path(artifact.path)
            if not path.is_absolute() or path.is_symlink() or not path.is_file():
                return cls._artifact_error(outcome, "artifact_path_invalid")
            if any(parent.is_symlink() for parent in path.parents):
                return cls._artifact_error(outcome, "artifact_parent_symlink")
            resolved = path.resolve(strict=True)
            if not resolved.is_relative_to(root):
                return cls._artifact_error(outcome, "artifact_outside_task_output")
            stat = resolved.stat()
            if stat.st_size > 64 * 1024 * 1024:
                return cls._artifact_error(outcome, "artifact_size_limit")
            digest = hashlib.sha256()
            with resolved.open("rb") as stream:
                for block in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(block)
            if digest.hexdigest() != artifact.sha256:
                return cls._artifact_error(outcome, "artifact_hash_mismatch")
            if artifact.size_bytes is not None and artifact.size_bytes != stat.st_size:
                return cls._artifact_error(outcome, "artifact_size_mismatch")
            verified.append(artifact)
        return outcome.model_copy(update={"artifacts": verified})

    @staticmethod
    def _artifact_error(
        outcome: CourseTaskExecutionResult, reason_code: str,
    ) -> CourseTaskExecutionResult:
        return outcome.model_copy(update={
            "execution_state": CourseExecutionState.ERROR,
            "evaluation_state": CourseEvaluationState.NOT_RUN,
            "reason_code": reason_code,
            "artifacts": [],
        })

