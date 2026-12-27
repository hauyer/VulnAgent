"""Public contract for an authorized course benchmark execution stage."""

from enum import Enum
from typing import Any, Protocol

from pydantic import Field

from .common import ContractModel
from .task import Task
from .tool import ArtifactRef


class CourseExecutionState(str, Enum):
    """Execution state; independent of both Task and vulnerability status."""

    COMPLETED = "completed"
    CANCELLED = "cancelled"
    BLOCKED = "blocked"
    ERROR = "error"


class CourseEvaluationState(str, Enum):
    """Official evaluator state for this particular course run."""

    PASSED = "passed"
    FAILED = "failed"
    SCORED = "scored"
    NOT_RUN = "not_run"
    UNAVAILABLE = "unavailable"


class CourseTaskExecutionResult(ContractModel):
    """Normalized, evidence-linked outcome from one course runner adapter."""

    task_id: str
    target_id: str
    dataset: str
    task_key: str
    run_id: str | None = None
    execution_state: CourseExecutionState
    evaluation_state: CourseEvaluationState = CourseEvaluationState.NOT_RUN
    evaluator: str | None = None
    model_provider: str | None = None
    model: str | None = None
    reason_code: str | None = None
    summary: dict[str, Any] = Field(default_factory=dict)
    artifacts: list[ArtifactRef] = Field(default_factory=list)


class CourseTaskExecutionPort(Protocol):
    """Execute one explicitly admitted course task using injected services."""

    async def execute(self, task: Task) -> CourseTaskExecutionResult: ...


class CancellableCourseTaskExecutionPort(CourseTaskExecutionPort, Protocol):
    """Optional course-runner capability for stopping owned work only."""

    def cancel_task(self, task_id: str) -> bool: ...

