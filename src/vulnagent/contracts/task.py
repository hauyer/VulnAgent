"""PUBLIC CONTRACT: task lifecycle and target DTOs."""
from datetime import datetime
from enum import Enum
from typing import Any, Protocol
from pydantic import Field
from .common import ContractModel, utc_now

ANALYSIS_MODE_KEY = "analysis_mode"
ANALYSIS_MODE_COURSE_TASK = "course_task"
ANALYSIS_MODE_RESEARCH = "research"
ANALYSIS_MODE_COURSE_IMPORT = "course_import"
ANALYSIS_MODE_LLM_VULNERABILITY = "llm_vulnerability"
ANALYSIS_MODE_NATIVE_FUZZ = "native_fuzz"

TASK_ORIGIN_LLM_VULNERABILITY = "llm_vulnerability_scanner"
TASK_LIFECYCLE_ORCHESTRATOR = "orchestrator"
TASK_LIFECYCLE_LEGACY_BYPASS = "legacy_bypass"

METADATA_ORIGIN = "origin"
METADATA_LIFECYCLE = "lifecycle"
METADATA_LLM_SCAN_ID = "llm_scan_id"
METADATA_LLM_SCAN_AUTHORIZED = "llm_scan_authorized"
METADATA_LEGACY_BYPASS = "legacy_lifecycle_bypass"
METADATA_LEGACY_ORIGIN_ADDED = "legacy_origin_added"


class TargetType(str, Enum):
    SOURCE = "source"
    BINARY = "binary"
    PROJECT = "project"
    ARCHIVE = "archive"

class TaskStatus(str, Enum):
    CREATED = "created"
    PROFILING = "profiling"
    PLANNING = "planning"
    ANALYZING = "analyzing"
    DYNAMIC_TESTING = "dynamic_testing"
    VERIFYING = "verifying"
    REPORTING = "reporting"
    COMPLETED = "completed"
    FAILED = "failed"

class Target(ContractModel):
    target_id: str
    path: str
    target_type: TargetType
    language: str | None = None
    file_format: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)

class Task(ContractModel):
    task_id: str
    target: Target
    status: TaskStatus = TaskStatus.CREATED
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)
    error: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class TaskRepository(Protocol):
    """Task persistence port consumed by orchestration."""

    def get_task(self, task_id: str) -> Task | None: ...
    def list_tasks(self) -> list[Task]: ...
    def update_task(self, task_id: str, *, status: TaskStatus | None = None, error: str | None = None, metadata: dict[str, Any] | None = None) -> Task: ...
    def replace_metadata(self, task_id: str, metadata: dict[str, Any]) -> Task: ...
