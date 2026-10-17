"""Adaptive strategy tests."""

from __future__ import annotations

from vulnagent.fuzz.adaptive_strategy import AdaptiveStrategy, Strategy, StrategyMetrics


class TestAdaptiveStrategy:
    def test_select_highest_efficiency(self) -> None:
        a = AdaptiveStrategy()
        m = {
            Strategy.GRAMMAR: StrategyMetrics(10, 0, 100, 0.1),
            Strategy.DIRECTED: StrategyMetrics(50, 0, 100, 0.5),
            Strategy.CONCOLIC: StrategyMetrics(5, 0, 100, 0.05),
        }
        assert a.select_strategy(m) == Strategy.DIRECTED

    def test_empty_returns_grammar(self) -> None:
        a = AdaptiveStrategy()
        assert a.select_strategy({}) == Strategy.GRAMMAR

    def test_should_switch_below_threshold(self) -> None:
        a = AdaptiveStrategy(min_efficiency=0.1)
        low = StrategyMetrics(1, 0, 100, 0.01)
        high = StrategyMetrics(50, 0, 100, 0.5)
        assert a.should_switch(Strategy.GRAMMAR, low) is True
        assert a.should_switch(Strategy.GRAMMAR, high) is False
