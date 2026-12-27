"""Stage 6: LLM-enhanced Root Cause Analysis agent.

Fuses sanitizer output, crash stack, nearby source, and multiple PoVs into a
single root-cause report with alternative causes and an evidence chain.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["RCAReport", "RCAAgent"]


@dataclass(frozen=True, slots=True)
class RCAReport:
    root_cause: str
    cwe: str
    evidence_chain: tuple[str, ...]
    patch_hint: str
    confidence: float
    alternative_causes: tuple[str, ...]


class RCAAgent:
    """LLM-based root cause analysis with multi-PoV fusion."""

    def __init__(self, llm=None):
        self.llm = llm

    def analyze(
        self,
        crash_stack: list[str],
        sanitizer_output: str = "",
        nearby_source: str = "",
        povs: list[str] | None = None,
    ) -> RCAReport:
        """Produce a structured root cause report."""
        povs = povs or []
        fault_api = crash_stack[0] if crash_stack else "unknown"
        evidence: list[str] = list(crash_stack)
        if sanitizer_output:
            evidence.append(sanitizer_output)
        if nearby_source:
            evidence.append(nearby_source)
        # Mock LLM analysis: infer CWE from stack top
        cwe = self._guess_cwe(fault_api)
        return RCAReport(
            root_cause=f"Unbounded access near {fault_api}",
            cwe=cwe,
            evidence_chain=tuple(evidence),
            patch_hint=f"Add length check before {fault_api}",
            confidence=0.6,
            alternative_causes=("use-after-free", "integer overflow"),
        )

    def _guess_cwe(self, fault_api: str) -> str:
        if "free" in fault_api:
            return "CWE-415"
        if "strcpy" in fault_api or "sprintf" in fault_api:
            return "CWE-120"
        if "malloc" in fault_api or "calloc" in fault_api:
            return "CWE-190"
        return "CWE-unknown"
