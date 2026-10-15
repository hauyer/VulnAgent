"""Batch B (course guide §4.B): stable CallSite registry / TargetRef tests.

The call-site ID must be a pure function of the source facts -- independent
of filter order, list order and rebuild path -- and a model-emitted
``file:line`` locator must resolve to the same reference the discovery layer
registered.
"""

from __future__ import annotations

import pytest

from vulnagent.research.call_site import (
    build_call_site_registry,
    extract_call_sites,
)
from vulnagent.research.hypothesis_generator import generate_hypotheses
from vulnagent.research.program_model import (
    ProgramMap,
    RepoSnapshot,
    SymbolRef,
)
from vulnagent.research.target_ref import (
    UNRESOLVED_PATH,
    CallSiteRegistry,
    TargetRef,
    stable_callsite_id,
)


def _fact(*, callee, file, line, column=5, enclosing="parse", file_hash="hh"):
    return {
        "callee": callee,
        "file": file,
        "line": line,
        "column": column,
        "qualified_function": enclosing,
        "function": enclosing,
        "arguments": ["a", "b", "n"],
        "file_hash": file_hash,
    }


def _pm(*facts, symbols=()):
    return ProgramMap(
        snapshot=RepoSnapshot(
            snapshot_id="snap-t", project_identity="t", commit="c1",
            target_dir=".",
            file_hashes={f["file"]: f["file_hash"] for f in facts},
        ),
        symbols=tuple(symbols),
        call_facts=tuple(facts),
        entry_points=({"name": "parse"},),
    )


def _sym(name, file, line_start=1, line_end=90, file_hash="hh"):
    return SymbolRef(
        name=name, qualified_name=name, kind="function", file=file,
        line_start=line_start, line_end=line_end, file_hash=file_hash,
    )


class TestStableId:
    def test_callsite_id_stable_across_filter_order(self) -> None:
        """The same physical call site keeps its ID when the dangerous-name
        filter changes which other sites are also extracted."""
        pm = _pm(
            _fact(callee="strcpy", file="f.c", line=10),
            _fact(callee="memcpy", file="f.c", line=20),
            symbols=(_sym("parse", "f.c"),),
        )
        # Filter only strcpy: it is the first (and only) accepted site.
        only_strcpy = {cs.site_id for cs in extract_call_sites(pm, {"strcpy"})}
        # Filter both: strcpy is now the second accepted site. Under the old
        # ordinal id the running count differed and the id moved; under the
        # stable id it must not.
        both = {cs.site_id for cs in extract_call_sites(pm, {"memcpy", "strcpy"})}
        strcpy_ids = {cs.site_id for cs in extract_call_sites(pm, {"strcpy"})}
        assert strcpy_ids == only_strcpy
        assert strcpy_ids <= both
        # The strcpy site is present in both filters with the SAME id.
        assert len(only_strcpy) == 1
        assert only_strcpy == (both & strcpy_ids)

    def test_callsite_id_same_file_same_line_same_id(self) -> None:
        """Cross-file same-name functions get DIFFERENT ids; the same
        file:line call point referenced repeatedly resolves to the SAME id."""
        pm = _pm(
            _fact(callee="strcpy", file="a.c", line=10, enclosing="parse",
                  file_hash="aaa"),
            _fact(callee="strcpy", file="b.c", line=10, enclosing="parse",
                  file_hash="bbb"),
            symbols=(_sym("parse", "a.c", file_hash="aaa"),
                     _sym("parse", "b.c", file_hash="bbb")),
        )
        sites = {cs.file: cs for cs in extract_call_sites(pm, {"strcpy"})}
        # Same function name, different files -> different physical sites.
        assert sites["a.c"].site_id != sites["b.c"].site_id

        # Re-registering the same file:line yields the same id.
        reg = CallSiteRegistry()
        ref_a = sites["a.c"].to_target_ref()
        first = reg.register(ref_a)
        second = reg.register(ref_a)
        assert first == second == sites["a.c"].site_id

    def test_callsite_id_diff_line_diff_id(self) -> None:
        """Same function, same callee, different line -> different id."""
        pm = _pm(
            _fact(callee="strcpy", file="f.c", line=10, column=4),
            _fact(callee="strcpy", file="f.c", line=30, column=4),
            symbols=(_sym("parse", "f.c"),),
        )
        sites = sorted(
            (cs for cs in extract_call_sites(pm, {"strcpy"})),
            key=lambda cs: cs.line or 0,
        )
        assert len(sites) == 2
        assert sites[0].line == 10 and sites[1].line == 30
        assert sites[0].site_id != sites[1].site_id

    def test_stable_id_binds_file_hash(self) -> None:
        """Changing the containing file's hash changes the id (the old id
        never bound file_hash at all)."""
        a = stable_callsite_id(
            source_snapshot_id="snap-t", file_path="f.c", file_hash="aaa111",
            enclosing_function="parse", callee_name="strcpy",
            line_start=10, line_end=10,
        )
        b = stable_callsite_id(
            source_snapshot_id="snap-t", file_path="f.c", file_hash="bbb222",
            enclosing_function="parse", callee_name="strcpy",
            line_start=10, line_end=10,
        )
        assert a != b


class TestTargetRefRegistry:
    def test_target_ref_resolves_file_line(self) -> None:
        """A registered TargetRef is found by file:line."""
        pm = _pm(
            _fact(callee="strcpy", file="a.c", line=20, column=5),
            symbols=(_sym("parse", "a.c"),),
        )
        reg = build_call_site_registry(pm, {"strcpy"})
        ref = reg.resolve("a.c", 20)
        assert ref is not None
        assert ref.file == "a.c" and ref.line == 20
        assert ref.enclosing_function == "parse"
        assert ref.callee_name == "strcpy"
        assert ref.source_location == "a.c:20:5"
        # Round-trip through the id lookup.
        assert reg.lookup_by_id(ref.stable_callsite_id) is ref

    def test_resolve_unknown_line_is_none(self) -> None:
        pm = _pm(
            _fact(callee="strcpy", file="a.c", line=20),
            symbols=(_sym("parse", "a.c"),),
        )
        reg = build_call_site_registry(pm, {"strcpy"})
        assert reg.resolve("a.c", 99) is None
        assert reg.resolve_status("a.c", 99) == "unresolved"

    def test_indirect_path_unknown_is_unresolved(self) -> None:
        """An entry that indirectly reaches the site through a wrapper leaves
        entry_to_callsite_path unresolved -- never an invented path."""
        pm = _pm(
            _fact(callee="strcpy", file="a.c", line=20),
            symbols=(_sym("parse", "a.c"),),
        )
        cs = extract_call_sites(pm, {"strcpy"})[0]
        # Harness entry calls a wrapper, not strcpy directly: the path from
        # entry to the call site is not known.
        ref = cs.to_target_ref(entry_api="LLVMFuzzerTestOneInput")
        assert ref.entry_api == "LLVMFuzzerTestOneInput"
        assert ref.entry_to_callsite_path == UNRESOLVED_PATH
        assert ref.path_resolved is False
        # Registering an unresolved path site must not raise.
        reg = CallSiteRegistry()
        reg.register(ref)
        assert reg.resolve("a.c", 20) is ref


class TestHypothesisDedup:
    def test_hypothesis_dedup_by_callsite_id(self) -> None:
        """Two concrete call points that invoke the SAME dangerous API (in
        different functions) produce TWO independent hypotheses -- the old
        callee-name dedup collapsed them into one."""
        pm = _pm(
            _fact(callee="strcpy", file="a.c", line=10, enclosing="parse_a",
                  file_hash="aaa"),
            _fact(callee="strcpy", file="b.c", line=30, enclosing="parse_b",
                  file_hash="bbb"),
            symbols=(_sym("parse_a", "a.c", file_hash="aaa"),
                     _sym("parse_b", "b.c", file_hash="bbb")),
        )
        hyps = generate_hypotheses(pm)
        strcpy_hyps = [h for h in hyps if h.target_sink == "strcpy"]
        # Two distinct call sites -> two hypotheses, not one.
        assert len(strcpy_hyps) == 2
        assert {h.reach_chain[0] for h in strcpy_hyps} == {"parse_a", "parse_b"}
        hypothesis_ids = {h.hypothesis_id for h in strcpy_hyps}
        assert len(hypothesis_ids) == 2
