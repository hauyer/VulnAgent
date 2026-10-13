"""WP4: explainable decision trace for the research planner.

Every planned step records its action, rationale, budget snapshot and
estimated consumption (prompt length / tool output / fuzz time) so the
"why did the planner order this, how much did it cost" is auditable and
stoppable.  Pure append-only; the driver persists it as part of the run
journal.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass(slots=True)
class TraceStep:
    seq: int
    action: str
    rationale: str
    created_at: str
    budget_snapshot: dict[str, Any] = field(default_factory=dict)
    estimated_prompt_tokens: int = 0
    estimated_tool_output_tokens: int = 0
    fuzz_seconds: int = 0
    gap_kind: str = ""
    candidate_id: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "action": self.action,
            "gap_kind": self.gap_kind,
            "rationale": self.rationale,
            "created_at": self.created_at,
            "budget_snapshot": dict(self.budget_snapshot),
            "estimated_prompt_tokens": self.estimated_prompt_tokens,
            "estimated_tool_output_tokens": self.estimated_tool_output_tokens,
            "fuzz_seconds": self.fuzz_seconds,
            "candidate_id": self.candidate_id,
        }


class DecisionTrace:
    """Append-only explainable planner trace for one task/run."""

    def __init__(self, task_id: str, run_id: str) -> None:
        self.task_id = task_id
        self.run_id = run_id
        self._steps: list[TraceStep] = []

    def record(
        self,
        *,
        action: str,
        rationale: str,
        budget_snapshot: dict[str, Any] | None = None,
        estimated_prompt_tokens: int = 0,
        estimated_tool_output_tokens: int = 0,
        fuzz_seconds: int = 0,
        gap_kind: str = "",
        candidate_id: str | None = None,
    ) -> TraceStep:
        step = TraceStep(
            seq=len(self._steps) + 1,
            action=action,
            rationale=rationale,
            created_at=datetime.now(timezone.utc).isoformat(),
            budget_snapshot=dict(budget_snapshot or {}),
            estimated_prompt_tokens=estimated_prompt_tokens,
            estimated_tool_output_tokens=estimated_tool_output_tokens,
            fuzz_seconds=fuzz_seconds,
            gap_kind=gap_kind,
            candidate_id=candidate_id,
        )
        self._steps.append(step)
        return step

    def stop_if_exhausted(
        self,
        ceilings: dict[str, int],
        usage: dict[str, float],
    ) -> bool:
        """True when any ceiling is hit — the driver stops before the next
        action (planner stop logic)."""
        for key, ceiling in ceilings.items():
            if usage.get(key, 0.0) >= ceiling:
                return True
        return False

    def steps(self) -> list[TraceStep]:
        return list(self._steps)

    def to_records(self) -> list[dict[str, Any]]:
        return [step.as_dict() for step in self._steps]


__all__ = ["DecisionTrace", "TraceStep"]
