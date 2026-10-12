"""Task checkpointing for long research runs (section 8.4.5).

The Journal, HypothesisBoard and spent-budget counters are serialized to
``<workspace>/.research/checkpoint.json`` after every state change; a
restart loads the checkpoint and resumes from the same state (container
crash recovery uses this + SnapshotStore for the file tree).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from vulnagent.contracts.research import (
    Budget,
    HypothesisRecord,
    ResearchJournal,
)
from vulnagent.research.loop import HypothesisBoard, ResearchLoop


class CheckpointError(RuntimeError):
    """Checkpoint cannot be written or loaded."""


@dataclass(slots=True)
class ResearchCheckpoint:
    """Serializable loop snapshot."""

    task_id: str
    state: str
    round: int
    budget: Budget
    spent_wallclock_s: float
    spent_cpu_min: float
    spent_tokens: int
    spent_actions: int
    journal: ResearchJournal
    hypotheses: list[HypothesisRecord]
    saved_at: str


def save_checkpoint(loop: ResearchLoop, workspace: Path) -> Path:
    """Persist the loop state under ``workspace/.research/checkpoint.json``."""
    checkpoint_dir = workspace / ".research"
    checkpoint_dir.mkdir(parents=True, exist_ok=True)
    payload = ResearchCheckpoint(
        task_id=loop.task_id,
        state=loop.state.value,
        round=loop.round,
        budget=loop.budget,
        spent_wallclock_s=loop._spent_wallclock_s,
        spent_cpu_min=loop._spent_cpu_min,
        spent_tokens=loop._spent_tokens,
        spent_actions=loop._spent_actions,
        journal=loop.journal,
        hypotheses=list(loop.board._records.values()),
        saved_at=datetime.now(timezone.utc).isoformat(),
    )
    path = checkpoint_dir / "checkpoint.json"
    path.write_text(
        json.dumps(
            payload.model_dump() if hasattr(payload, "model_dump") else _as_dict(payload),
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )
    return path


def load_checkpoint(workspace: Path) -> ResearchCheckpoint:
    """Load a checkpoint from the workspace (raises if absent)."""
    path = workspace / ".research" / "checkpoint.json"
    if not path.is_file():
        raise CheckpointError(f"no checkpoint at {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    return ResearchCheckpoint(
        task_id=data["task_id"],
        state=data["state"],
        round=data["round"],
        budget=Budget(**data["budget"]),
        spent_wallclock_s=data["spent_wallclock_s"],
        spent_cpu_min=data["spent_cpu_min"],
        spent_tokens=data["spent_tokens"],
        spent_actions=data["spent_actions"],
        journal=ResearchJournal(**data["journal"]),
        hypotheses=[HypothesisRecord(**h) for h in data["hypotheses"]],
        saved_at=data["saved_at"],
    )


def resume_loop(workspace: Path) -> ResearchLoop:
    """Rebuild a running loop from the checkpoint."""
    cp = load_checkpoint(workspace)
    board = HypothesisBoard()
    for hypothesis in cp.hypotheses:
        board._records[hypothesis.hypothesis_id] = hypothesis
    loop = ResearchLoop(
        task_id=cp.task_id,
        budget=cp.budget,
        board=board,
        journal=cp.journal,
    )
    loop.state = _state_from_name(cp.state)
    loop.round = cp.round
    loop._spent_wallclock_s = cp.spent_wallclock_s
    loop._spent_cpu_min = cp.spent_cpu_min
    loop._spent_tokens = cp.spent_tokens
    loop._spent_actions = cp.spent_actions
    return loop


def _state_from_name(name: str):
    from vulnagent.research.loop import ResearchState

    return ResearchState(name)


def _as_dict(checkpoint: ResearchCheckpoint) -> dict:
    """Dataclass fallback serialization (contract models are pydantic)."""
    return {
        "task_id": checkpoint.task_id,
        "state": checkpoint.state,
        "round": checkpoint.round,
        "budget": checkpoint.budget.model_dump(),
        "spent_wallclock_s": checkpoint.spent_wallclock_s,
        "spent_cpu_min": checkpoint.spent_cpu_min,
        "spent_tokens": checkpoint.spent_tokens,
        "spent_actions": checkpoint.spent_actions,
        "journal": checkpoint.journal.model_dump(),
        "hypotheses": [h.model_dump() for h in checkpoint.hypotheses],
        "saved_at": checkpoint.saved_at,
    }
