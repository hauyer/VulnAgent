"""Usage parsing never converts "unknown" into zero (COST-05, COST-17)."""

from __future__ import annotations

import pytest

from vulnagent.llm.usage_accounting import (
    UsageTotals,
    reported_tokens,
    usage_state,
)


@pytest.mark.parametrize(
    "usage, expected",
    [
        (None, (None, "missing")),
        ({}, (None, "missing")),
        ({"total_tokens": 0}, (0, "reported")),
        ({"total_tokens": 100}, (100, "reported")),
        ({"prompt_tokens": 80, "completion_tokens": 20}, (100, "derived")),
        ({"input_tokens": 32}, (None, "partial")),
        ({"total_tokens": 10, "prompt_tokens": 20}, (None, "inconsistent")),
        ({"total_tokens": True}, (None, "invalid")),
        ({"total_tokens": -1}, (None, "invalid")),
        ({"total_tokens": 10, "input_tokens": 6, "prompt_tokens": 7}, (None, "invalid")),
        ({"completion_tokens": 4}, (None, "partial")),
    ],
)
def test_reported_tokens(usage: object, expected: tuple[int | None, str]) -> None:
    assert reported_tokens(usage) == expected


def test_usage_state_keeps_partial_and_inconsistent_apart() -> None:
    assert usage_state(
        known_total_tokens=0, metered_responses=0, unknown_usage_responses=0,
        invalid_usage_responses=0) == "unknown"
    assert usage_state(
        known_total_tokens=10, metered_responses=1, unknown_usage_responses=0,
        invalid_usage_responses=0) == "complete"
    assert usage_state(
        known_total_tokens=10, metered_responses=1, unknown_usage_responses=1,
        invalid_usage_responses=0) == "partial"
    assert usage_state(
        known_total_tokens=10, metered_responses=1, unknown_usage_responses=0,
        invalid_usage_responses=1) == "inconsistent"
    assert usage_state(
        known_total_tokens=10, metered_responses=1, unknown_usage_responses=0,
        invalid_usage_responses=0, unresolved_attempts=1) == "partial"


def test_usage_totals_never_mix_currencies() -> None:
    totals = UsageTotals()
    totals.add({"total_tokens": 100, "cost": 0.5, "currency": "USD"})
    totals.add({"total_tokens": 50, "cost": 2.0, "currency": "CNY"})
    snapshot = totals.snapshot()
    assert snapshot["total_tokens"] == 150
    assert snapshot["cost"] is None
    assert snapshot["currency"] == "mixed"
    assert snapshot["cost_by_currency"] == {"USD": 0.5, "CNY": 2.0}


def test_usage_totals_record_unknown_and_invalid_calls() -> None:
    totals = UsageTotals()
    totals.add({"total_tokens": 7})
    totals.add({})
    totals.add({"total_tokens": "lots"})
    totals.add(None)
    snapshot = totals.snapshot()
    assert snapshot["logical_calls"] == 4
    assert snapshot["metered_calls"] == 1
    assert snapshot["unknown_usage_calls"] == 2
    assert snapshot["invalid_usage_calls"] == 1
    assert snapshot["usage_complete"] is False


def test_zero_is_a_verified_zero_not_an_unknown() -> None:
    totals = UsageTotals()
    totals.add({"total_tokens": 0})
    snapshot = totals.snapshot()
    assert snapshot["metered_calls"] == 1
    assert snapshot["unknown_usage_calls"] == 0
    assert snapshot["usage_complete"] is True
