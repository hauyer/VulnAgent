"""P0-1: call-site model tests."""

from __future__ import annotations

from vulnagent.research.call_site import extract_call_sites
from vulnagent.research.program_model import ProgramMap, RepoSnapshot, SymbolRef


def _pm() -> ProgramMap:
    return ProgramMap(
        snapshot=RepoSnapshot(
            snapshot_id="s", project_identity="t", commit="", target_dir=".",
        ),
        symbols=(
            SymbolRef(name="parse", qualified_name="parse", kind="function",
                      file="parse.c", line_start=10, line_end=90, file_hash="h1"),
            SymbolRef(name="strcpy", qualified_name="strcpy", kind="function",
                      file="", line_start=0, line_end=0, file_hash=""),
        ),
        # parse calls strcpy twice (two edges) -> two distinct call sites.
        call_graph={"parse": ("strcpy", "strcpy")},
        entry_points=({"name": "parse"},),
    )


class TestCallSite:
    def test_two_calls_become_two_sites(self) -> None:
        sites = extract_call_sites(_pm(), {"strcpy"})
        assert len(sites) == 2
        assert sites[0].site_id != sites[1].site_id

    def test_enclosing_and_callee_correct(self) -> None:
        sites = extract_call_sites(_pm(), {"strcpy"})
        for s in sites:
            assert s.enclosing_symbol == "parse"
            assert s.resolved_callee == "strcpy"
            assert s.file == "parse.c"

    def test_unknown_line_is_unresolved_not_unreachable(self) -> None:
        sites = extract_call_sites(_pm(), {"strcpy"})
        for s in sites:
            assert s.line is None
            assert s.resolution_status == "unresolved"
            assert s.resolution_status != "unreachable"

    def test_non_dangerous_callee_ignored(self) -> None:
        pm = ProgramMap(
            snapshot=RepoSnapshot(
                snapshot_id="s", project_identity="t", commit="", target_dir=".",
            ),
            symbols=(SymbolRef(name="parse", qualified_name="parse", kind="function",
                               file="parse.c", line_start=1, line_end=90, file_hash="h"),),
            call_graph={"parse": ("helper",)},
            entry_points=({"name": "parse"},),
        )
        assert extract_call_sites(pm, {"strcpy"}) == ()


def _pm_with_facts(**fact_overrides) -> ProgramMap:
    fact = {
        "callee": "memcpy", "file": "src/parse.c", "line": 42, "column": 8,
        "qualified_function": "parse_string", "function": "parse_string",
        "arguments": ["dst", "src", "n"], "file_hash": "abcdef1234567890",
    }
    fact.update(fact_overrides)
    return ProgramMap(
        snapshot=RepoSnapshot(
            snapshot_id="s", project_identity="t", commit="", target_dir=".",
            file_hashes={"src/parse.c": "abcdef1234567890"},
        ),
        symbols=(SymbolRef(name="parse_string", qualified_name="parse_string",
                           kind="function", file="src/parse.c", line_start=10,
                           line_end=90, file_hash="abcdef1234567890"),),
        call_facts=(fact,),
        entry_points=({"name": "parse_string"},),
    )


class TestCallSiteSourceIdentity:
    def test_parsed_call_site_carries_full_identity(self) -> None:
        """A resolvable AST call fact must carry file/line/column/enclosing and
        a source-snapshot evidence pointer, and be marked resolved."""
        sites = extract_call_sites(_pm_with_facts(), {"memcpy"})
        assert len(sites) == 1
        s = sites[0]
        assert s.resolution_status == "resolved"
        assert s.file == "src/parse.c"
        assert s.line == 42 and s.column == 8
        assert s.enclosing_symbol == "parse_string"
        assert s.resolved_callee == "memcpy"
        # evidence_ref binds the call to the source snapshot hash.
        assert "src/parse.c:42:8" in s.evidence_ref
        assert "abcdef12" in s.evidence_ref
        assert s.arg_range == (0, 3)

    def test_call_site_without_source_is_unresolved(self) -> None:
        """A fact with no real file (unknown) must be unresolved, never
        silently upgraded to a resolved location."""
        sites = extract_call_sites(_pm_with_facts(file="unknown", line=None, column=None),
                                   {"memcpy"})
        assert len(sites) == 1
        s = sites[0]
        assert s.resolution_status == "unresolved"
        assert s.file == "unknown"
        assert s.line is None
        assert s.resolution_status != "resolved"

    def test_two_calls_same_line_disambiguated_by_column(self) -> None:
        """P0-A dedup: sibling calls on the same line at different columns are
        two distinct sites, not collapsed."""
        pm = ProgramMap(
            snapshot=RepoSnapshot(snapshot_id="s", project_identity="t", commit="",
                                  target_dir="."),
            symbols=(SymbolRef(name="f", qualified_name="f", kind="function",
                               file="f.c", line_start=1, line_end=20, file_hash="h"),),
            call_facts=(
                {"callee": "memcpy", "file": "f.c", "line": 10, "column": 4,
                 "qualified_function": "f"},
                {"callee": "memcpy", "file": "f.c", "line": 10, "column": 22,
                 "qualified_function": "f"},
            ),
            entry_points=({"name": "f"},),
        )
        sites = extract_call_sites(pm, {"memcpy"})
        assert len(sites) == 2
        assert {s.column for s in sites} == {4, 22}
