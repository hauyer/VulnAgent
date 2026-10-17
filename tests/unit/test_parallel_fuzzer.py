"""Parallel fuzzing orchestrator tests."""

from __future__ import annotations

from vulnagent.fuzz.directed_fuzzer import FuzzSeed
from vulnagent.fuzz.parallel_fuzzer import ParallelConfig, ParallelFuzzOrchestrator


class _MockRunner:
    def __init__(self, new_seeds: list[FuzzSeed] | None = None):
        self.new = new_seeds or []
        self.calls = 0

    def run_batch(self, seeds: list[FuzzSeed], time_budget: int) -> list[FuzzSeed]:
        self.calls += 1
        return self.new


class TestParallelFuzzer:
    def test_runs_all_workers(self) -> None:
        runner = _MockRunner()
        orch = ParallelFuzzOrchestrator(runner, ParallelConfig(n_workers=4))
        orch.run([FuzzSeed("seed-1")])
        assert runner.calls == 4

    def test_new_seeds_synced(self) -> None:
        runner = _MockRunner([FuzzSeed("new-1"), FuzzSeed("new-2")])
        orch = ParallelFuzzOrchestrator(runner, ParallelConfig(n_workers=2))
        result = orch.run([FuzzSeed("base")])
        texts = {s.text for s in result}
        assert "new-1" in texts and "new-2" in texts

    def test_dedup(self) -> None:
        runner = _MockRunner([FuzzSeed("dup")])
        orch = ParallelFuzzOrchestrator(runner, ParallelConfig(n_workers=3))
        result = orch.run([FuzzSeed("dup")])
        dup_count = sum(1 for s in result if s.text == "dup")
        assert dup_count == 1
