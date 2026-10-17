"""Multi-engine scheduler tests."""

from __future__ import annotations

from vulnagent.fuzz.multi_engine_scheduler import MultiEngineScheduler


class TestMultiEngineScheduler:
    def test_allocate_proportional(self) -> None:
        s = MultiEngineScheduler(total_cpu=8)
        eff = {"libfuzzer": 0.6, "aflpp": 0.3, "honggfuzz": 0.1}
        alloc = s.allocate(eff)
        assert sum(a.cpu_share for a in alloc) == 1.0
        libfuzzer = [a for a in alloc if a.engine == "libfuzzer"][0]
        assert libfuzzer.cpu_share > 0.5

    def test_zero_efficiency_even_split(self) -> None:
        s = MultiEngineScheduler()
        alloc = s.allocate({})
        assert len(alloc) == 3
        assert all(abs(a.cpu_share - 1.0/3.0) < 0.01 for a in alloc)
