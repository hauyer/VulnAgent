"""Multi-agent debate panel.

Three LLM agents argue from attacker/defender/auditor perspectives.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["DebateResult", "DebatePanel"]


@dataclass(frozen=True, slots=True)
class DebateResult:
    consensus: str
    disagreement: str
    final_confidence: float
    attacker_view: str
    defender_view: str
    auditor_view: str


class DebatePanel:
    """Three-agent debate over a vulnerability candidate."""

    def __init__(self, llm=None):
        self.llm = llm

    def debate(self, candidate_desc: str, evidence: list[str]) -> DebateResult:
        """Run a three-perspective debate."""
        # Mock: generate three perspectives
        attacker = f"Attacker: {candidate_desc[:60]} — exploitable via crafted input"
        defender = f"Defender: {candidate_desc[:60]} — input is validated upstream"
        auditor = f"Auditor: {candidate_desc[:60]} — needs reproduction to confirm"

        # Determine consensus based on evidence strength
        evidence_strength = len(evidence)
        if evidence_strength >= 3:
            consensus = "likely_exploitable"
            confidence = 0.8
        elif evidence_strength >= 1:
            consensus = "uncertain"
            confidence = 0.5
        else:
            consensus = "likely_false_positive"
            confidence = 0.3

        return DebateResult(
            consensus=consensus,
            disagreement="Attacker says exploitable, defender disputes validation gap",
            final_confidence=confidence,
            attacker_view=attacker,
            defender_view=defender,
            auditor_view=auditor,
        )
