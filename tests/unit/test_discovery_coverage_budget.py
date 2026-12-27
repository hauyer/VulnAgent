"""Regression coverage for fresh source-coverage budget protection."""

from vulnagent.automation.discovery import (
    _COVERAGE_BUILD_RESERVE_S,
    _COVERAGE_BUILD_TIMEOUT_S,
    _COVERAGE_EXPORT_RESERVE_S,
    _COVERAGE_EXPORT_TIMEOUT_S,
    _COVERAGE_FRESH_RESERVE_S,
    _COVERAGE_REUSE_RESERVE_S,
    _COVERAGE_REPLAY_RESERVE_S,
    _COVERAGE_REPLAY_TIMEOUT_S,
    _TURN_ACTION_READBACK_RESERVE_S,
    _minimum_research_action_budget_s,
)


def test_fresh_coverage_reserve_covers_measured_cold_build() -> None:
    # The current authorized libarchive CMake configure took 1164.6 seconds.
    # Keep enough room for that configure plus compiling coverage artifacts.
    assert _COVERAGE_BUILD_TIMEOUT_S >= 1164.6
    # Timeouts stay safety ceilings; the reserve is the measured coverage
    # build cost (/tmp scratch, 99s) plus replay and export with margin.
    assert _COVERAGE_BUILD_RESERVE_S >= 99.0
    assert _COVERAGE_FRESH_RESERVE_S == (
        _COVERAGE_BUILD_RESERVE_S
        + _COVERAGE_REPLAY_RESERVE_S
        + _COVERAGE_EXPORT_RESERVE_S
    )
    assert _COVERAGE_FRESH_RESERVE_S < (
        _COVERAGE_BUILD_TIMEOUT_S
        + _COVERAGE_REPLAY_TIMEOUT_S
        + _COVERAGE_EXPORT_TIMEOUT_S
    )


def test_research_action_keeps_post_fuzz_coverage_and_readback_reserved() -> None:
    assert _COVERAGE_REUSE_RESERVE_S == (
        _COVERAGE_REPLAY_RESERVE_S + _COVERAGE_EXPORT_RESERVE_S
    )
    assert _minimum_research_action_budget_s("fuzz", coverage_built=True) == (
        _TURN_ACTION_READBACK_RESERVE_S + _COVERAGE_REUSE_RESERVE_S
    )
    # If a fresh source-coverage build cannot fit, same-build fuzz still gives
    # useful inline feedback; attribution remains unavailable and is reported
    # honestly rather than blocking all remaining task budget.
    assert _minimum_research_action_budget_s("fuzz", coverage_built=False) == (
        _TURN_ACTION_READBACK_RESERVE_S
    )
    assert _minimum_research_action_budget_s(
        "probe_seed", coverage_built=False,
    ) == _TURN_ACTION_READBACK_RESERVE_S + _COVERAGE_FRESH_RESERVE_S
    assert _minimum_research_action_budget_s(
        "improve_harness", coverage_built=True,
    ) == _TURN_ACTION_READBACK_RESERVE_S + _COVERAGE_FRESH_RESERVE_S
