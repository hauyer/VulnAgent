"""ResearchBudget ledger: four-dimension metering (M2)."""

from __future__ import annotations

import pytest

from vulnagent.contracts.research import Budget
from vulnagent.llm.research_budget import (
    ResearchBudgetExhausted,
    ResearchBudgetLedger,
)


def _ledger(**overrides) -> ResearchBudgetLedger:
    budget = Budget(**overrides)
    return ResearchBudgetLedger(task_id="t1", budget=budget)


class TestResearchBudgetLedger:
    def test_charge_all_dimensions(self) -> None:
        ledger = _ledger()
        ledger.charge(dimension="wallclock_s", amount=100)
        ledger.charge(dimension="cpu_minutes", amount=10)
        ledger.charge(dimension="tokens", amount=5_000)
        ledger.charge(dimension="actions", amount=4)
        assert ledger.snapshot()["spent"]["tokens"] == 5_000

    def test_remaining_never_negative(self) -> None:
        ledger = _ledger(wallclock_s=60)
        with pytest.raises(ResearchBudgetExhausted):
            ledger.charge(dimension="wallclock_s", amount=120)
        assert ledger.remaining()["wallclock_s"] == 0

    def test_dimension_exhaustion_raises(self) -> None:
        ledger = _ledger(kernel_actions=2)
        ledger.charge(dimension="actions", amount=1)
        ledger.charge(dimension="actions", amount=1)
        with pytest.raises(ResearchBudgetExhausted) as exc:
            ledger.charge(dimension="actions", amount=1)
        assert exc.value.dimension == "actions"

    def test_exhausted_flag_per_dimension(self) -> None:
        ledger = _ledger(tokens_total=100)
        ledger.charge(dimension="tokens", amount=100)
        assert ledger.exhausted("tokens")
        assert not ledger.exhausted("actions")

    def test_unknown_dimension_rejected(self) -> None:
        ledger = _ledger()
        with pytest.raises(ValueError):
            ledger.charge(dimension="flops", amount=1)

    def test_snapshot_shape(self) -> None:
        ledger = _ledger()
        ledger.charge(dimension="actions", amount=1, note="fuzz run")
        snapshot = ledger.snapshot()
        assert snapshot["event_count"] == 1
        assert snapshot["remaining"]["actions"] == Budget().kernel_actions - 1
