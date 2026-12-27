"""Task progress callbacks stay scoped across asynchronous worker threads."""

import asyncio

from vulnagent.contracts import Evidence, EvidenceType
from vulnagent.utils.task_progress import (
    bind_task_progress_recorder,
    persist_task_progress,
)


async def test_task_progress_recorder_propagates_to_to_thread_and_resets() -> None:
    evidence = Evidence(
        evidence_id="progress-evidence",
        task_id="progress-task",
        evidence_type=EvidenceType.TOOL_RESULT,
        source="test",
        description="synthetic intermediate progress",
        reliability=0.5,
        created_by="test",
    )
    recorded: list[Evidence] = []

    with bind_task_progress_recorder(recorded.append):
        await asyncio.to_thread(persist_task_progress, evidence)

    assert recorded == [evidence]
    persist_task_progress(evidence)
    assert recorded == [evidence]
