"""Tests for the coverage-plateau early-stop and doubling time-budget decision."""

from __future__ import annotations

from vulnagent.research.coverage_plateau import (
    SAMPLED_COVERAGE_SOURCE,
    RoundObservation,
    next_time_budget_seconds,
    should_stop_on_plateau,
)


def _obs(round_index: int, cov: float, wall: float = 10.0,
         source: str = "full_corpus") -> RoundObservation:
    return RoundObservation(
        round_index=round_index, coverage_value=cov, wall_seconds=wall,
        coverage_source=source,
    )


def test_two_consecutive_flat_gains_trigger_stop():
    # 10.0 -> 10.4 (+0.4pp) -> 10.6 (+0.2pp): both below 1.0pp threshold.
    observations = [_obs(0, 10.0), _obs(1, 10.4), _obs(2, 10.6)]
    decision = should_stop_on_plateau(observations)
    assert decision.stop is True
    assert decision.reason == "plateau_detected"
    assert decision.consecutive_flat_rounds == 2


def test_steady_growth_keeps_going():
    observations = [_obs(0, 10.0), _obs(1, 12.5), _obs(2, 15.0)]
    decision = should_stop_on_plateau(observations)
    assert decision.stop is False
    assert decision.reason == "progressing"
    assert decision.consecutive_flat_rounds == 0


def test_single_round_history_is_insufficient():
    decision = should_stop_on_plateau([_obs(0, 10.0)])
    assert decision.stop is False
    assert decision.reason == "insufficient_history"
    assert decision.consecutive_flat_rounds == 0


def test_empty_history_is_insufficient():
    decision = should_stop_on_plateau([])
    assert decision.stop is False
    assert decision.reason == "insufficient_history"


def test_gain_exactly_at_threshold_is_not_flat():
    # gain == plateau_gain_pp is not strictly below it, so it still progresses.
    observations = [_obs(0, 10.0), _obs(1, 11.0)]
    decision = should_stop_on_plateau(observations, plateau_gain_pp=1.0)
    assert decision.stop is False
    assert decision.consecutive_flat_rounds == 0


def test_big_gain_after_a_previous_plateau_resets_the_counter():
    # Rounds 1->2->3 were flat; round 4 jumps by 14.4pp, so the newest
    # observation is not flat and the loop continues (stateless caller
    # simply re-feeds the full history each round).
    observations = [
        _obs(0, 10.0),
        _obs(1, 10.3),
        _obs(2, 10.5),
        _obs(3, 10.6),
        _obs(4, 25.0),
    ]
    decision = should_stop_on_plateau(observations)
    assert decision.stop is False
    assert decision.reason == "progressing"
    assert decision.consecutive_flat_rounds == 0


def test_sampled_points_cannot_trigger_early_stop():
    """A sampled tail that looks flat must not stop a still-growing full run."""
    observations = [
        _obs(0, 6100.0, source="full_corpus"),
        _obs(1, 6120.0, source=SAMPLED_COVERAGE_SOURCE),
        _obs(2, 6125.0, source=SAMPLED_COVERAGE_SOURCE),
        _obs(3, 6500.0, source="full_corpus"),
    ]
    decision = should_stop_on_plateau(observations)
    assert decision.stop is False
    assert decision.reason == "progressing"
    assert decision.consecutive_flat_rounds == 0


def test_only_sampled_points_disable_early_stop():
    """With no full-corpus point, the plateau rule must not decide at all."""
    observations = [
        _obs(0, 6100.0, source=SAMPLED_COVERAGE_SOURCE),
        _obs(1, 6101.0, source=SAMPLED_COVERAGE_SOURCE),
        _obs(2, 6102.0, source=SAMPLED_COVERAGE_SOURCE),
    ]
    decision = should_stop_on_plateau(observations)
    assert decision.stop is False
    assert decision.reason == "insufficient_full_history"


def test_full_points_still_trigger_stop_while_a_sample_spikes():
    """Conversely, sampled noise cannot mask a genuine full-corpus plateau."""
    observations = [
        _obs(0, 10.0),
        _obs(1, 10.2),
        _obs(2, 30.0, source=SAMPLED_COVERAGE_SOURCE),
        _obs(3, 10.3),
    ]
    decision = should_stop_on_plateau(observations)
    assert decision.stop is True
    assert decision.reason == "plateau_detected"
    assert decision.consecutive_flat_rounds == 2


def test_time_budget_doubles_each_round():
    assert next_time_budget_seconds(0) == 30.0
    assert next_time_budget_seconds(1) == 60.0
    assert next_time_budget_seconds(2) == 120.0
    assert next_time_budget_seconds(3) == 240.0
    assert next_time_budget_seconds(4) == 480.0


def test_time_budget_is_capped():
    assert next_time_budget_seconds(5) == 960.0
    assert next_time_budget_seconds(6) == 960.0
    assert next_time_budget_seconds(100) == 960.0


def test_time_budget_custom_base_and_factor():
    assert next_time_budget_seconds(0, base_seconds=15.0, factor=2.0, cap=120.0) == 15.0
    assert next_time_budget_seconds(3, base_seconds=15.0, factor=2.0, cap=120.0) == 120.0
