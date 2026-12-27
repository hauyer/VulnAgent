"""P0-5: budget field-name regression (roadmap 2026-10-14).

The schema field is ``kernel_actions``; callers that wrote ``actions=...`` had
their value silently dropped (extra fields ignored) and got the default 200.
These tests lock the corrected behavior and guard against regression.
"""

from __future__ import annotations

from vulnagent.contracts.research import Budget


class TestBudgetField:
    def test_wrong_field_name_falls_back_to_default(self) -> None:
        # Document the old bug: actions=7 is ignored, lands on default 200.
        b = Budget(actions=7)  # type: ignore[call-arg]
        assert b.kernel_actions == 200

    def test_correct_field_name_takes_effect(self) -> None:
        b = Budget(kernel_actions=7)
        assert b.kernel_actions == 7

    def test_boundary_zero_and_one(self) -> None:
        # ge=1 means 0 is rejected; 1 is accepted.
        import pytest
        with pytest.raises(Exception):
            Budget(kernel_actions=0)
        assert Budget(kernel_actions=1).kernel_actions == 1

    def test_large_value_not_capped_to_default(self) -> None:
        b = Budget(kernel_actions=500)
        assert b.kernel_actions == 500
