"""Stage 5: Ensemble orchestrator — multiple independent discovery modules.

Runs 4 independent discovery modules in parallel (directed fuzz, concolic,
parallel fuzz, LLM PoV generation) and fuses their results. One module
failing does not stop the others.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol

__all__ = ["DiscoveryModule", "ModuleResult", "EnsembleOrchestrator"]


class DiscoveryModule(Protocol):
    """A single discovery module (directed/concolic/parallel/llm_pov)."""

    name: str

    def run(self, program_map: Any, experiment_spec: Any) -> "ModuleResult":
        ...


@dataclass(frozen=True, slots=True)
class ModuleResult:
    module_name: str
    candidates: tuple[Any, ...] = ()
    seeds: tuple[str, ...] = ()
    metrics: dict = field(default_factory=dict)


class EnsembleOrchestrator:
    """Run multiple discovery modules and fuse their results."""

    def __init__(self, modules: list[DiscoveryModule]):
        self.modules = modules

    def run_all(self, program_map: Any, experiment_spec: Any) -> list[ModuleResult]:
        """Run all modules sequentially (testable) — real deployment parallelizes."""
        results: list[ModuleResult] = []
        for m in self.modules:
            try:
                results.append(m.run(program_map, experiment_spec))
            except Exception:
                results.append(ModuleResult(module_name=m.name))
        return results

    def fuse_results(self, results: list[ModuleResult]) -> tuple[list, list]:
        """Deduplicate candidates and merge seeds across modules."""
        seen_candidates: set[str] = set()
        fused_candidates: list = []
        fused_seeds: list[str] = []
        for r in results:
            for c in r.candidates:
                cid = getattr(c, "vulnerability_id", str(c))
                if cid not in seen_candidates:
                    seen_candidates.add(cid)
                    fused_candidates.append(c)
            for s in r.seeds:
                if s not in fused_seeds:
                    fused_seeds.append(s)
        return fused_candidates, fused_seeds
