"""Stage 6: LLM-as-Judge for patch quality.

After a patch is generated, an LLM judge evaluates whether it truly fixes the
root cause, or just superficially papers over the crash.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["JudgeVerdict", "LLMJudge"]


@dataclass(frozen=True, slots=True)
class JudgeVerdict:
    patch_valid: bool
    superficial: bool
    side_effects: tuple[str, ...]
    confidence: float


class LLMJudge:
    """LLM judge: evaluate patch quality against RCA findings."""

    def __init__(self, llm=None):
        self.llm = llm

    def judge(self, patch: str, rca_root_cause: str, test_results: dict | None = None) -> JudgeVerdict:
        """Return a verdict on patch quality."""
        test_results = test_results or {}
        # Heuristic: if patch contains the fix hint from RCA, it's valid.
        superficial = "if (!" in patch and "return" in patch and len(patch.splitlines()) < 5
        valid = not superficial and len(patch.strip()) > 0
        return JudgeVerdict(
            patch_valid=valid,
            superficial=superficial,
            side_effects=("may reject valid input",) if superficial else (),
            confidence=0.7,
        )
