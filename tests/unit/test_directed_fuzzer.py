"""Directed fuzzer tests."""

from __future__ import annotations

from vulnagent.fuzz.directed_fuzzer import DirectedConfig, DirectedFuzzer, FuzzSeed
from vulnagent.research.program_model import ProgramMap, RepoSnapshot, SymbolRef


def _pm() -> ProgramMap:
    return ProgramMap(
        snapshot=RepoSnapshot(snapshot_id="s", project_identity="t", commit="", target_dir="."),
        symbols=(
            SymbolRef(name="parse", qualified_name="parse", kind="function", file="p.c", line_start=1, line_end=100, file_hash="h"),
            SymbolRef(name="process", qualified_name="process", kind="function", file="p.c", line_start=1, line_end=100, file_hash="h"),
            SymbolRef(name="strcpy", qualified_name="strcpy", kind="function", file="", line_start=0, line_end=0, file_hash=""),
        ),
        call_graph={"parse": ("process",), "process": ("strcpy",)},
        entry_points=({"name": "parse"},),
    )


class TestDirectedFuzzer:
    def test_sink_distance_zero(self) -> None:
        f = DirectedFuzzer(_pm(), DirectedConfig(target_sink="strcpy"))
        assert f.distance_to_sink("strcpy") == 0

    def test_direct_caller_distance_one(self) -> None:
        f = DirectedFuzzer(_pm(), DirectedConfig(target_sink="strcpy"))
        assert f.distance_to_sink("process") == 1

    def test_indirect_distance_two(self) -> None:
        f = DirectedFuzzer(_pm(), DirectedConfig(target_sink="strcpy"))
        assert f.distance_to_sink("parse") == 2

    def test_unknown_function_negative(self) -> None:
        f = DirectedFuzzer(_pm(), DirectedConfig(target_sink="strcpy"))
        assert f.distance_to_sink("nonexistent") == -1

    def test_energy_decays_with_distance(self) -> None:
        f = DirectedFuzzer(_pm(), DirectedConfig(target_sink="strcpy"))
        s0 = f.assign_energy("x", "strcpy")
        s1 = f.assign_energy("x", "process")
        s2 = f.assign_energy("x", "parse")
        assert s0.energy > s1.energy > s2.energy > 0

    def test_unknown_energy_zero(self) -> None:
        f = DirectedFuzzer(_pm(), DirectedConfig(target_sink="strcpy"))
        s = f.assign_energy("x", "nonexistent")
        assert s.energy == 0.0

    def test_rank_seeds(self) -> None:
        f = DirectedFuzzer(_pm(), DirectedConfig(target_sink="strcpy"))
        seeds = [
            FuzzSeed("a", energy=0.49),
            FuzzSeed("b", energy=1.0),
            FuzzSeed("c", energy=0.34),
        ]
        ranked = f.rank_seeds(seeds)
        assert ranked[0].text == "b"
        assert ranked[-1].text == "c"
