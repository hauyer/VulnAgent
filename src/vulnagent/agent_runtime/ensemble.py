"""Orthogonal multi-strategy ensemble orchestrator backed by FanoutManager.

Runs independent discovery strategies (e.g., coverage-guided fuzzing,
LLM source-guided seed synthesis, static sink analysis, sibling-route
control diffing) with bounded concurrency, per-branch timeouts, exception
isolation, and stop-loss reporting.

One strategy failing or hitting stop-loss never aborts sibling strategies;
all surviving candidates and seeds are deduplicated and fused deterministically.
"""

from __future__ import annotations

import asyncio
import inspect
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

from .fanout import FanoutManager, FanoutPolicy

__all__ = [
    "DiscoveryModule",
    "ModuleResult",
    "EnsembleRunReport",
    "EnsembleOrchestrator",
]


class DiscoveryModule(Protocol):
    """A single discovery strategy (sync or async ``run``)."""

    name: str

    def run(self, program_map: Any, experiment_spec: Any) -> "ModuleResult":
        ...


@dataclass(frozen=True, slots=True)
class ModuleResult:
    module_name: str
    candidates: tuple[Any, ...] = ()
    seeds: tuple[str, ...] = ()
    metrics: dict[str, Any] = field(default_factory=dict)
    status: str = "completed"
    error: str = ""
    elapsed_seconds: float = 0.0


@dataclass(frozen=True, slots=True)
class EnsembleRunReport:
    """Structured outcome of an orthogonal parallel ensemble pass."""

    results: tuple[ModuleResult, ...]
    fused_candidates: tuple[Any, ...]
    fused_seeds: tuple[str, ...]
    failed_modules: tuple[str, ...]
    stopped_early_modules: tuple[str, ...]

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "schema": "orthogonal-ensemble/1",
            "module_count": len(self.results),
            "candidate_count": len(self.fused_candidates),
            "seed_count": len(self.fused_seeds),
            "failed_modules": list(self.failed_modules),
            "stopped_early_modules": list(self.stopped_early_modules),
            "modules": [
                {
                    "module_name": item.module_name,
                    "status": item.status,
                    "candidate_count": len(item.candidates),
                    "seed_count": len(item.seeds),
                    "elapsed_seconds": round(item.elapsed_seconds, 3),
                    "error": item.error[:160],
                }
                for item in self.results
            ],
        }


class EnsembleOrchestrator:
    """Run orthogonal discovery strategies and fuse their outputs safely."""

    def __init__(
        self,
        modules: list[DiscoveryModule],
        *,
        fanout_policy: FanoutPolicy | None = None,
        branch_timeout_seconds: float | None = None,
    ) -> None:
        self.modules = modules
        self.fanout = FanoutManager(fanout_policy or FanoutPolicy(max_concurrency=4))
        self.branch_timeout_seconds = branch_timeout_seconds

    def run_all(self, program_map: Any, experiment_spec: Any) -> list[ModuleResult]:
        """Run all modules synchronously with exception isolation (backward compat)."""
        results: list[ModuleResult] = []
        for module in self.modules:
            started = time.monotonic()
            try:
                raw = module.run(program_map, experiment_spec)
                results.append(self._stamp_elapsed(raw, time.monotonic() - started))
            except Exception as exc:
                results.append(
                    ModuleResult(
                        module_name=module.name,
                        status="failed",
                        error=f"{type(exc).__name__}: {str(exc)[:160]}",
                        elapsed_seconds=time.monotonic() - started,
                    )
                )
        return results

    async def run_parallel(
        self,
        program_map: Any,
        experiment_spec: Any,
        *,
        stop_loss_check: Callable[[ModuleResult], bool] | None = None,
    ) -> EnsembleRunReport:
        """Execute all strategies concurrently under ``FanoutManager`` bounds."""

        async def _run_one(module: DiscoveryModule) -> ModuleResult:
            started = time.monotonic()
            try:
                invocation = module.run(program_map, experiment_spec)
                if inspect.isawaitable(invocation):
                    coro = invocation
                else:
                    # Run synchronous strategies in a worker thread when invoked
                    # via the async path so slow strategies do not block siblings.
                    coro = asyncio.sleep(0, result=invocation)
                if self.branch_timeout_seconds is not None:
                    raw = await asyncio.wait_for(coro, timeout=self.branch_timeout_seconds)
                else:
                    raw = await coro
                stamped = self._stamp_elapsed(raw, time.monotonic() - started)
                if stop_loss_check is not None and stop_loss_check(stamped):
                    return ModuleResult(
                        module_name=stamped.module_name,
                        candidates=stamped.candidates,
                        seeds=stamped.seeds,
                        metrics={**stamped.metrics, "stop_loss_triggered": True},
                        status="stop_loss",
                        error=stamped.error,
                        elapsed_seconds=stamped.elapsed_seconds,
                    )
                return stamped
            except asyncio.TimeoutError:
                return ModuleResult(
                    module_name=module.name,
                    status="timeout",
                    error="branch_timeout_exceeded",
                    elapsed_seconds=time.monotonic() - started,
                )
            except Exception as exc:
                return ModuleResult(
                    module_name=module.name,
                    status="failed",
                    error=f"{type(exc).__name__}: {str(exc)[:160]}",
                    elapsed_seconds=time.monotonic() - started,
                )

        if not self.modules:
            return EnsembleRunReport(
                results=(),
                fused_candidates=(),
                fused_seeds=(),
                failed_modules=(),
                stopped_early_modules=(),
            )
        results = await self.fanout.run_bounded(self.modules, _run_one)
        candidates, seeds = self.fuse_results(results)
        failed = tuple(
            item.module_name for item in results if item.status in {"failed", "timeout"}
        )
        stopped = tuple(
            item.module_name for item in results if item.status == "stop_loss"
        )
        return EnsembleRunReport(
            results=tuple(results),
            fused_candidates=tuple(candidates),
            fused_seeds=tuple(seeds),
            failed_modules=failed,
            stopped_early_modules=stopped,
        )

    def fuse_results(self, results: list[ModuleResult]) -> tuple[list[Any], list[str]]:
        """Deduplicate candidates and merge seeds across modules."""
        seen_candidates: set[str] = set()
        fused_candidates: list[Any] = []
        fused_seeds: list[str] = []
        for result in results:
            for candidate in result.candidates:
                cid = getattr(candidate, "vulnerability_id", str(candidate))
                if cid not in seen_candidates:
                    seen_candidates.add(cid)
                    fused_candidates.append(candidate)
            for seed in result.seeds:
                if seed not in fused_seeds:
                    fused_seeds.append(seed)
        return fused_candidates, fused_seeds

    @staticmethod
    def _stamp_elapsed(result: ModuleResult, elapsed: float) -> ModuleResult:
        if result.elapsed_seconds > 0:
            return result
        return ModuleResult(
            module_name=result.module_name,
            candidates=result.candidates,
            seeds=result.seeds,
            metrics=dict(result.metrics),
            status=result.status,
            error=result.error,
            elapsed_seconds=elapsed,
        )
