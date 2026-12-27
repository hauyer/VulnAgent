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
    #: Stage F (guide 3.F.3): the 5-tuple decision chain. The decision is
    #: recorded DECISION-FIRST with ``expected_change`` filled; after the action
    #: runs, :meth:`DecisionTrace.close_step` fills ``actual_outcome`` and
    #: ``hypothesis_updated`` so a sealed product reads the whole chain:
    #: current evidence -> reason -> expected change -> actual observation ->
    #: whether the hypothesis moved.
    expected_change: str = ""
    actual_outcome: str = ""
    hypothesis_updated: str = ""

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
            "expected_change": self.expected_change,
            "actual_outcome": self.actual_outcome,
            "hypothesis_updated": self.hypothesis_updated,
        }


class DecisionTrace:
    """Append-only explainable planner trace for one task/run."""

    def __init__(self, task_id: str, run_id: str) -> None:
        self.task_id = task_id
        self.run_id = run_id
        self._steps: list[TraceStep] = []
        # P1: when set, every record() FLUSHES immediately so a mid-run crash
        # keeps the decisions already made (the old code wrote the trace only
        # once at the very end, losing everything on an early exit).
        self.persist_path: Any = None

    def flush(self) -> None:
        if self.persist_path is None:
            return
        try:
            import json
            from pathlib import Path
            p = Path(self.persist_path)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(
                json.dumps({"task_id": self.task_id, "run_id": self.run_id,
                            "steps": self.to_records()}, indent=2),
                encoding="utf-8",
            )
        except Exception:  # persistence must never break the run
            pass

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
        expected_change: str = "",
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
            expected_change=expected_change,
        )
        self._steps.append(step)
        self.flush()
        return step

    def close_step(
        self,
        seq: int,
        *,
        actual_outcome: str,
        hypothesis_updated: str = "",
    ) -> None:
        """Fill the post-action half of a decision's 5-tuple.

        Called AFTER the action executed: ``actual_outcome`` is the new
        observation's status/note, ``hypothesis_updated`` describes how the
        evidence ledger moved (strengthened / weakened / switched / unknown /
        none). Persistence flushes so the sealed product always reads the
        complete chain.
        """
        for step in self._steps:
            if step.seq == seq:
                step.actual_outcome = actual_outcome
                if hypothesis_updated:
                    step.hypothesis_updated = hypothesis_updated
                break
        self.flush()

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

    def adopt(self, other: "DecisionTrace") -> None:
        """Append another trace's records (kept in recording order).

        Used to merge a sub-loop's decision-first records into the outer run
        trace without re-recording them (which would lose ordering and timing).
        P1: adopted steps are RE-SEQUENCED so every step keeps a globally
        unique sequence number -- the old extend() kept the sub-trace's local
        seqs (1..n), which collided with the outer trace's existing ones.
        """
        for step in other.steps():
            step.seq = len(self._steps) + 1
            self._steps.append(step)
        self.flush()

    def to_records(self) -> list[dict[str, Any]]:
        return [step.as_dict() for step in self._steps]


__all__ = ["DecisionTrace", "TraceStep"]
