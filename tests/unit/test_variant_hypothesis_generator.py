"""Variant hypothesis generator (Big Sleep) tests."""

from __future__ import annotations

from vulnagent.research.patch_analyzer import PatchPattern
from vulnagent.research.program_model import ProgramMap, RepoSnapshot, SymbolRef
from vulnagent.research.variant_hypothesis import VariantHypothesisGenerator


def _pm() -> ProgramMap:
    return ProgramMap(
        snapshot=RepoSnapshot(snapshot_id="s", project_identity="t", commit="", target_dir="."),
        symbols=(
            SymbolRef(name="parse", qualified_name="parse", kind="function", file="p.c", line_start=1, line_end=100, file_hash="h"),
            SymbolRef(name="process", qualified_name="process", kind="function", file="p.c", line_start=1, line_end=100, file_hash="h"),
            SymbolRef(name="strcpy", qualified_name="strcpy", kind="function", file="", line_start=0, line_end=0, file_hash=""),
        ),
        call_graph={"parse": ("strcpy",), "process": ("strcpy",)},
        entry_points=({"name": "parse"},),
    )


class TestVariantHypothesisGenerator:
    def test_finds_all_same_sink_callsites(self) -> None:
        gen = VariantHypothesisGenerator(_pm())
        pattern = PatchPattern(
            pattern_id="pat-abc123", cwe="CWE-120",
            changed_functions=("parse",), added_checks=("boundary_check",),
            removed_calls=("strcpy",), description="",
        )
        hyps = gen.generate(pattern)
        assert len(hyps) == 2
        assert all(h.target_sink == "strcpy" for h in hyps)

    def test_find_similar_sinks(self) -> None:
        gen = VariantHypothesisGenerator(_pm())
        pattern = PatchPattern(
            pattern_id="pat-abc123", cwe="CWE-120",
            changed_functions=(), added_checks=(),
            removed_calls=("strcpy",), description="",
        )
        pairs = gen.find_similar_sinks(pattern)
        assert ("parse", "strcpy") in pairs
        assert ("process", "strcpy") in pairs
