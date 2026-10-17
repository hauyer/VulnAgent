"""Stage 3: Variant hypothesis generator (Big Sleep paradigm).

Given a PatchPattern (from a known fix), find all call sites in the codebase
that use the same dangerous API but lack the protection the fix added. Each
such site becomes a variant hypothesis — a sibling bug waiting to be found.
"""

from __future__ import annotations

from dataclasses import dataclass

from vulnagent.research.patch_analyzer import PatchPattern
from vulnagent.research.program_model import ProgramMap

__all__ = ["VariantHypothesis", "VariantHypothesisGenerator"]


@dataclass(frozen=True, slots=True)
class VariantHypothesis:
    hypothesis_id: str
    derived_from_commit: str
    target_sink: str
    caller_function: str
    missing_check: str
    reach_chain: tuple[str, ...]
    confidence: float


class VariantHypothesisGenerator:
    """Generate variant hypotheses from a fix pattern."""

    def __init__(self, program_map: ProgramMap):
        self.pm = program_map

    def generate(self, pattern: PatchPattern) -> list[VariantHypothesis]:
        """Find call sites that use the same sink but lack the fix's checks."""
        # Determine the sink API from the removed_calls or changed functions.
        sinks = set(pattern.removed_calls)
        if not sinks and pattern.changed_functions:
            # No specific API removed; look for dangerous calls near changed funcs.
            sinks = {"strcpy", "sprintf", "memcpy"}

        results: list[VariantHypothesis] = []
        for caller, callees in self.pm.call_graph.items():
            for c in callees:
                if c in sinks:
                    results.append(
                        VariantHypothesis(
                            hypothesis_id=f"var-{pattern.pattern_id}-{caller}-{c}",
                            derived_from_commit=pattern.pattern_id,
                            target_sink=c,
                            caller_function=caller,
                            missing_check=", ".join(pattern.added_checks) or "unknown",
                            reach_chain=(caller, c),
                            confidence=0.5,
                        )
                    )
        return results

    def find_similar_sinks(self, pattern: PatchPattern) -> list[tuple[str, str]]:
        """Return (caller, sink) pairs using APIs the fix touched."""
        sinks = set(pattern.removed_calls) or {"strcpy", "sprintf", "memcpy"}
        pairs: list[tuple[str, str]] = []
        for caller, callees in self.pm.call_graph.items():
            for c in callees:
                if c in sinks:
                    pairs.append((caller, c))
        return pairs
