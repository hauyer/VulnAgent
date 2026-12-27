"""Cross-project variant promotion engine.

Given a fix pattern, search N target projects for the same vulnerability class.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from vulnagent.research.patch_analyzer import PatchPattern
from vulnagent.research.variant_hypothesis import VariantHypothesis

__all__ = ["CrossProjectTarget", "CrossProjectEngine", "CrossProjectResult"]


@dataclass(frozen=True, slots=True)
class CrossProjectTarget:
    project_name: str
    call_graph: dict[str, tuple[str, ...]]


@dataclass(frozen=True, slots=True)
class CrossProjectResult:
    project_name: str
    variant_hypotheses: tuple[VariantHypothesis, ...]


class CrossProjectEngine:
    """Promote a patch pattern across multiple projects."""

    def run(self, pattern: PatchPattern, targets: list[CrossProjectTarget]) -> list[CrossProjectResult]:
        """Search each target project for variant vulnerabilities."""
        results: list[CrossProjectResult] = []
        sinks = set(pattern.removed_calls) or {"strcpy", "sprintf", "memcpy"}
        for target in targets:
            hyps: list[VariantHypothesis] = []
            for caller, callees in target.call_graph.items():
                for c in callees:
                    if c in sinks:
                        hyps.append(VariantHypothesis(
                            hypothesis_id=f"var-{pattern.pattern_id}-{target.project_name}-{caller}",
                            derived_from_commit=pattern.pattern_id,
                            target_sink=c,
                            caller_function=caller,
                            missing_check=", ".join(pattern.added_checks),
                            reach_chain=(caller, c),
                            confidence=0.5,
                        ))
            results.append(CrossProjectResult(
                project_name=target.project_name,
                variant_hypotheses=tuple(hyps),
            ))
        return results
