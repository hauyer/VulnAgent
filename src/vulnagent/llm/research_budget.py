"""ResearchBudget ledger: 4-dimension metering (section 6.6).

Extends the existing ``BudgetedLLM`` (token/call metering) with the
research dimensions — wall-clock, CPU-minutes and kernel actions — so
"cost per bug" is measurable and the loop's budget guards stay honest.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from vulnagent.contracts.research import Budget


class ResearchBudgetExhausted(RuntimeError):
    """Raised when a dimension hits its hard ceiling."""

    code = "RESEARCH_BUDGET_EXHAUSTED"

    def __init__(self, task_id: str, dimension: str) -> None:
        self.task_id = task_id
        self.dimension = dimension
        super().__init__(f"[{task_id}] budget dimension exhausted: {dimension}")


@dataclass(slots=True)
class ResearchBudgetLedger:
    """Four-dimension accounting against one ``Budget``."""

    task_id: str
    budget: Budget
    wallclock_s: float = 0.0
    cpu_minutes: float = 0.0
    tokens: int = 0
    actions: int = 0
    events: list[dict[str, object]] = field(default_factory=list)

    def charge(
        self,
        *,
        dimension: str,
        amount: float | int,
        note: str = "",
    ) -> None:
        if dimension == "wallclock_s":
            self.wallclock_s += amount
        elif dimension == "cpu_minutes":
            self.cpu_minutes += amount
        elif dimension == "tokens":
            self.tokens += int(amount)
        elif dimension == "actions":
            self.actions += int(amount)
        else:
            raise ValueError(f"unknown dimension {dimension!r}")
        self.events.append(
            {
                "dimension": dimension,
                "amount": amount,
                "note": note,
                "remaining": self.remaining(),
            }
        )
        if self._real_remaining(dimension) < 0:
            raise ResearchBudgetExhausted(self.task_id, dimension)

    def _real_remaining(self, dimension: str) -> float | int:
        """True (unclamped) remaining before max(0) projection."""
        budget = self.budget
        if dimension == "wallclock_s":
            return budget.wallclock_s - self.wallclock_s
        if dimension == "cpu_minutes":
            return budget.cpu_minutes - self.cpu_minutes
        if dimension == "tokens":
            return budget.tokens_total - self.tokens
        if dimension == "actions":
            return budget.kernel_actions - self.actions
        raise ValueError(f"unknown dimension {dimension!r}")

    def remaining(self) -> dict[str, int | float]:
        return {
            "wallclock_s": max(0, self.budget.wallclock_s - self.wallclock_s),
            "cpu_minutes": max(0, self.budget.cpu_minutes - self.cpu_minutes),
            "tokens": max(0, self.budget.tokens_total - self.tokens),
            "actions": max(0, self.budget.kernel_actions - self.actions),
        }

    def exhausted(self, dimension: str | None = None) -> bool:
        if dimension is not None:
            return self._real_remaining(dimension) <= 0
        return all(
            self._real_remaining(dim) <= 0
            for dim in ("wallclock_s", "cpu_minutes", "tokens", "actions")
        )

    def snapshot(self) -> dict[str, object]:
        return {
            "task_id": self.task_id,
            "spent": {
                "wallclock_s": self.wallclock_s,
                "cpu_minutes": self.cpu_minutes,
                "tokens": self.tokens,
                "actions": self.actions,
            },
            "remaining": self.remaining(),
            "event_count": len(self.events),
        }
