"""Debate panel tests."""

from __future__ import annotations

from vulnagent.llm.debate_panel import DebatePanel


class TestDebatePanel:
    def test_debate_with_evidence(self) -> None:
        panel = DebatePanel()
        result = panel.debate(
            "strcpy in parse function",
            evidence=["crash log", "sanitizer output", "source snippet"],
        )
        assert result.consensus == "likely_exploitable"
        assert result.final_confidence > 0.7
        assert result.attacker_view
        assert result.defender_view

    def test_debate_without_evidence(self) -> None:
        panel = DebatePanel()
        result = panel.debate("unknown candidate", evidence=[])
        assert result.consensus == "likely_false_positive"
