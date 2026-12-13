"""Wave L4: per-task hard cap for strong-reasoning escalation."""

from __future__ import annotations

import pytest

from vulnagent.research.tiered_escalation import EscalationCallBudget


def test_budget_never_exceeds_three_calls() -> None:
    budget = EscalationCallBudget(max_calls=3)
    assert [budget.try_acquire() for _ in range(4)] == [True, True, True, False]
    assert budget.used == 3
    assert budget.remaining == 0


def test_budget_consumes_nothing_when_no_model_is_called() -> None:
    budget = EscalationCallBudget(max_calls=1)
    assert budget.used == 0
    assert budget.try_acquire() is True
    assert budget.try_acquire() is False


def test_invalid_budget_is_rejected() -> None:
    with pytest.raises(ValueError):
        EscalationCallBudget(max_calls=0)
