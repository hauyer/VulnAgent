from __future__ import annotations

from vulnagent.verification.patch_investigator import (
    deep_round_request_options,
    deep_round_step_budget,
)


def test_compact_round_clamps_steps_to_eight() -> None:
    assert deep_round_step_budget(12, compact_context=True) == 8
    assert deep_round_step_budget(8, compact_context=True) == 8
    assert deep_round_step_budget(5, compact_context=True) == 5
    assert deep_round_step_budget(12, compact_context=False) == 12


def test_compact_round_defaults_timeout_180s_and_preserves_override() -> None:
    assert deep_round_request_options(
        {"max_tokens": 6144, "reasoning_effort": "low"},
        compact_context=True)["timeout_seconds"] == 180.0
    assert deep_round_request_options(
        None, compact_context=True)["timeout_seconds"] == 180.0
    explicit = deep_round_request_options(
        {"timeout_seconds": 90.0}, compact_context=True)
    assert explicit["timeout_seconds"] == 90.0
    plain = deep_round_request_options(
        {"max_tokens": 8192}, compact_context=False)
    assert "timeout_seconds" not in plain