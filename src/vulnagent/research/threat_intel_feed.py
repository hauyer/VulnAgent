"""Threat intelligence feed.

Pulls latest CVE indicators and triggers variant analysis.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["ThreatIndicator", "ThreatIntelFeed"]


@dataclass(frozen=True, slots=True)
class ThreatIndicator:
    cve_id: str
    affected_product: str
    indicator_pattern: str
    severity: str


class ThreatIntelFeed:
    """Feed of threat intelligence indicators."""

    def __init__(self):
        self._indicators: list[ThreatIndicator] = []

    def load_sample(self) -> None:
        """Load sample indicators (mock for testing)."""
        self._indicators = [
            ThreatIndicator(
                cve_id="CVE-2025-9999",
                affected_product="sqlite",
                indicator_pattern="strcpy without length check",
                severity="critical",
            ),
            ThreatIndicator(
                cve_id="CVE-2025-8888",
                affected_product="cjson",
                indicator_pattern="integer overflow in size calculation",
                severity="high",
            ),
        ]

    def indicators_for_product(self, product: str) -> list[ThreatIndicator]:
        """Return indicators affecting a specific product."""
        return [i for i in self._indicators if i.affected_product == product]

    def all_indicators(self) -> list[ThreatIndicator]:
        return list(self._indicators)
