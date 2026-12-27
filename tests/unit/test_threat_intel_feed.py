"""Threat intel feed tests."""

from __future__ import annotations

from vulnagent.research.threat_intel_feed import ThreatIntelFeed


class TestThreatIntelFeed:
    def test_load_sample(self) -> None:
        feed = ThreatIntelFeed()
        feed.load_sample()
        assert len(feed.all_indicators()) == 2

    def test_filter_by_product(self) -> None:
        feed = ThreatIntelFeed()
        feed.load_sample()
        sqlite_indicators = feed.indicators_for_product("sqlite")
        assert len(sqlite_indicators) == 1
        assert sqlite_indicators[0].cve_id == "CVE-2025-9999"
