"""Stage B1: coverage profile tests."""

from __future__ import annotations

from vulnagent.research.coverage_profile import build_profile
from vulnagent.research.program_model import (
    ProgramMap,
    RepoSnapshot,
    SymbolRef,
)


def _pm(symbols: list[SymbolRef], call_graph: dict[str, tuple[str, ...]],
        entry_points: list[dict]) -> ProgramMap:
    return ProgramMap(
        snapshot=RepoSnapshot(
            snapshot_id="snap-test", project_identity="test", commit="",
            target_dir=".",
        ),
        symbols=tuple(symbols),
        call_graph=call_graph,
        entry_points=tuple(entry_points),
    )


def _sym(name: str, lines: int) -> SymbolRef:
    return SymbolRef(
        name=name, qualified_name=name, kind="function",
        file="f.c", line_start=1, line_end=1 + lines, file_hash="x",
    )


class TestCoverageProfile:
    def test_complex_functions_ranked_by_size(self) -> None:
        pm = _pm(
            symbols=[_sym("small", 3), _sym("huge", 120), _sym("medium", 20)],
            call_graph={},
            entry_points=[],
        )
        profile = build_profile(pm, top_n=2)
        assert [c.name for c in profile.complex_functions] == ["huge", "medium"]
        assert profile.complex_functions[0].lines == 120

    def test_reachable_bfs_from_entries(self) -> None:
        pm = _pm(
            symbols=[_sym("entry", 5), _sym("a", 5), _sym("b", 5), _sym("c", 5)],
            call_graph={"entry": ("a",), "a": ("b",)},
            entry_points=[{"name": "entry"}],
        )
        profile = build_profile(pm)
        assert {"entry", "a", "b"} <= set(profile.reachable_functions)
        # c is never reached from any entry point.
        assert "c" in profile.unreachable_functions

    def test_unreachable_is_all_minus_reachable(self) -> None:
        pm = _pm(
            symbols=[_sym("entry", 5), _sym("leaf", 5)],
            call_graph={"entry": ()},
            entry_points=[{"name": "entry"}],
        )
        profile = build_profile(pm)
        assert "entry" in profile.reachable_functions
        assert "leaf" in profile.unreachable_functions

    def test_summary_text_lists_gaps(self) -> None:
        pm = _pm(
            symbols=[_sym("big", 50), _sym("small", 2)],
            call_graph={},
            entry_points=[{"name": "big"}],
        )
        profile = build_profile(pm)
        text = profile.summary_text()
        assert "complex_top" in text
        assert "reachable=" in text
