"""Ensemble orchestrator tests."""

from __future__ import annotations

from vulnagent.agent_runtime.ensemble import EnsembleOrchestrator, ModuleResult


class _GoodModule:
    name = "good"
    def run(self, program_map, spec):
        return ModuleResult(module_name="good", candidates=("cand-1",), seeds=("seed-a",))


class _FailingModule:
    name = "bad"
    def run(self, program_map, spec):
        raise RuntimeError("boom")


class TestEnsemble:
    def test_failing_module_does_not_stop_others(self) -> None:
        ens = EnsembleOrchestrator([_GoodModule(), _FailingModule()])
        results = ens.run_all(None, None)
        assert len(results) == 2
        assert results[0].module_name == "good"
        assert results[1].module_name == "bad"

    def test_fuse_dedup(self) -> None:
        ens = EnsembleOrchestrator([_GoodModule(), _GoodModule()])
        results = ens.run_all(None, None)
        cands, seeds = ens.fuse_results(results)
        assert len(cands) == 1  # dedup
        assert "seed-a" in seeds
