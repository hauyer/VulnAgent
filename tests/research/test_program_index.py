"""WP2 composition tests: one ProgramMap / TargetRef registry per task.

Acceptance (architecture_repair_plan_2026-10-16.md WP2):

* the same physical call site referenced by parsing, planning and verification
  resolves to the SAME stable id;
* two calls on the same line are NOT merged;
* a missing / unknown source location stays ``unresolved`` -- never guessed;
* a header *declaration* is not an AST call site: it is never resolved by
  ``file:line`` and its id does not depend on scan order.
"""

from __future__ import annotations

from pathlib import Path

from vulnagent.automation.target_ingest import TargetIngestor
from vulnagent.research.call_site import extract_call_sites
from vulnagent.research.program_index import (
    build_program_index,
    index_from_ingest_and_map,
)
from vulnagent.research.program_model import ProgramMap, RepoSnapshot
from vulnagent.research.target_ref import (
    AMBIGUOUS,
    RESOLVED,
    UNRESOLVED,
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


def _pm(*facts, snapshot_id="snap-map"):
    return ProgramMap(
        snapshot=RepoSnapshot(
            snapshot_id=snapshot_id, project_identity="t", commit="c1",
            target_dir=".",
            file_hashes={f["file"]: f["file_hash"] for f in facts},
        ),
        call_facts=tuple(facts),
    )


def _declared(name, header="libx.h", hhash="h1"):
    sid = stable_callsite_id(
        source_snapshot_id="snap-map", file_path=header, file_hash=hhash,
        enclosing_function="(public-entry)", callee_name=name,
        line_start=0, line_end=0, column=-1, occurrence=0,
    )
    return TargetRef(
        source_location=f"{header}:0", stable_callsite_id=sid,
        enclosing_function="(public-entry)", callee_name=name,
        file=header, line=None, column=None, file_hash=hhash,
        source_snapshot_id="snap-map", entry_api=name,
    )


class TestUnifiedIdentity:
    def test_same_callsite_id_across_parse_plan_verify(self) -> None:
        """parse (extract) -> plan (locate) -> verify (id lookup) all land on
        the same stable id through the shared registry."""
        pm = _pm(_fact(callee="strcpy", file="parse.c", line=42, column=7))
        # parse stage
        parsed = extract_call_sites(pm, {"strcpy"})
        assert len(parsed) == 1
        # assemble the one index
        index = index_from_ingest_and_map(None, pm)
        # plan stage resolves file:line
        planned = index.locate(file="parse.c", line=42)
        assert planned["status"] == RESOLVED
        # verify stage looks the id back up
        verified = index.registry.lookup_by_id(planned["callsite_id"])
        assert verified is not None
        # all three agree on the identity
        assert planned["callsite_id"] == parsed[0].site_id == verified.stable_callsite_id
        assert verified.file == "parse.c" and verified.line == 42

    def test_two_calls_same_line_not_merged(self) -> None:
        """Two sibling calls on the same line (different columns) stay two
        distinct sites -- the registry reports the line as ambiguous rather
        than collapsing them."""
        pm = _pm(
            _fact(callee="memcpy", file="util.c", line=10, column=5),
            _fact(callee="memcpy", file="util.c", line=10, column=40),
        )
        sites = extract_call_sites(pm, {"memcpy"})
        assert len(sites) == 2
        assert sites[0].site_id != sites[1].site_id

        index = index_from_ingest_and_map(None, pm)
        ids = {ref.stable_callsite_id for ref in index.call_sites}
        assert len(ids) == 2  # not collapsed to one
        # The line holds two sites -> the caller must disambiguate by id,
        # never by guessing which one.
        assert index.registry.resolve_status("util.c", 10) == AMBIGUOUS
        assert index.registry.resolve("util.c", 10) is None

    def test_missing_source_stays_unresolved(self) -> None:
        """A call fact without a real file / line is emitted unresolved and is
        never resolved by a file:line lookup; an unknown id stays unresolved."""
        pm = _pm(
            _fact(callee="strcpy", file="parse.c", line=42, column=7),
            _fact(callee="free", file="unknown", line=None, column=None),
        )
        index = index_from_ingest_and_map(None, pm)
        unknown = [r for r in index.call_sites if r.callee_name == "free"]
        assert len(unknown) == 1
        assert unknown[0].resolution_status == UNRESOLVED

        # No registered site at an invented location -> unresolved, not guessed.
        assert index.locate(file="nope.c", line=999)["status"] == UNRESOLVED
        # An id that does not exist in the shared registry -> unresolved.
        assert index.locate(callsite_id="cs-does-not-exist")["status"] == UNRESOLVED


class TestDeclaredEntrySeparation:
    def test_declared_entry_is_not_a_call_site(self) -> None:
        """A header declaration has line=None: it is selectable as a harness
        entry but can never be resolved by file:line (not a vuln location)."""
        index = build_program_index(
            source_snapshot_id="snap-map",
            declared_entries=(_declared("x_open"), _declared("x_close")),
            call_sites=(),
        )
        assert set(index.entry_api_names) == {"x_open", "x_close"}
        # file:line lookup never returns a declaration.
        assert index.registry.resolve("libx.h", 0) is None
        assert index.registry.resolve_status("libx.h", 0) == UNRESOLVED
        # but the declaration id is reachable by id (harness entry selection).
        ref = index.registry.lookup_by_id(index.declared_entries[0].stable_callsite_id)
        assert ref is not None and ref.entry_api == "x_open"

    def test_declared_entry_id_independent_of_scan_order(self) -> None:
        """Reversing the declaration scan order must not shift the ids."""
        first = build_program_index(
            source_snapshot_id="snap-map",
            declared_entries=(_declared("a"), _declared("b"), _declared("c")),
        )
        second = build_program_index(
            source_snapshot_id="snap-map",
            declared_entries=(_declared("c"), _declared("b"), _declared("a")),
        )
        assert {r.stable_callsite_id for r in first.declared_entries} == {
            r.stable_callsite_id for r in second.declared_entries
        }


class TestIngestAndMapFold:
    def test_ingest_declarations_and_map_share_one_snapshot_id(
        self, tmp_path: Path
    ) -> None:
        """The ingest registry (header declarations) and the ProgramMap (AST
        facts) fold into one index under one snapshot identity."""
        proj = tmp_path / "libx-1.0"
        (proj / "include").mkdir(parents=True)
        (proj / "include" / "libx.h").write_text(
            "x_ctx *x_open(const uint8_t *data, size_t size);\n"
            "void x_close(x_ctx *ctx);\n",
            encoding="utf-8",
        )
        (proj / "libx.c").write_text(
            "void x_parse(x_ctx *c){strcpy(c->buf, c->in);}\n", encoding="utf-8"
        )
        ingest = TargetIngestor(tmp_path / "ws").ingest(str(proj))

        pm = _pm(
            _fact(callee="strcpy", file="libx.c", line=1, column=0,
                  enclosing="x_parse", file_hash="lc"),
            snapshot_id="snap-map",
        )
        index = index_from_ingest_and_map(ingest, pm)

        # One unified identity, taken from the ProgramMap snapshot.
        assert index.source_snapshot_id == "snap-map"
        for ref in index.declared_entries:
            assert ref.source_snapshot_id == "snap-map"
        # Both populations live in the same registry.
        assert len(index.call_sites) == 1
        assert set(index.entry_api_names) >= {"x_open", "x_close"}
        # The AST call site resolves by file:line.
        located = index.locate(file="libx.c", line=1)
        assert located["status"] == RESOLVED
