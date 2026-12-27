"""AUD-18 (c): the explicit taint entry population is a request input.

The request carries ``taint_entry_names``; the index freezes the normalized set
as ``taint_entry_basis`` and the taint projection uses it INSTEAD of the
conservative fallback chain. Two hard requirements are pinned here:

* no clue (absent / empty / non-list) must behave exactly as before, including
  the ``no_entry_points`` outcome and an unchanged ``taint_digest``;
* two different entry sets on ONE snapshot must never share a ``taint_digest``,
  otherwise ``ensure_taint`` would accept A's summary for B.

The only new fail-closed branch is the entry-count ceiling: ``> 2048`` entries
yield ``budget_exhausted`` / ``taint_budget_exhausted:max_entry_names`` with
``paths == ()`` - never ``no_path`` and never a partial path set.
"""

from __future__ import annotations

from pathlib import Path

from vulnagent.research.program_index import (
    ensure_taint,
    index_digest,
    index_from_ingest_and_map,
)
from vulnagent.research.program_model import ProgramModelProvider
from vulnagent.research.target_ref import TargetRef
from vulnagent.research.taint import (
    MAX_TAINT_ENTRY_NAMES,
    REASON_BUDGET_PREFIX,
    REASON_FUNCTION_IDENTITY_MISSING,
    REASON_NATIVE_FACTS_UNAVAILABLE,
    REASON_NO_ENTRY_POINTS,
    TaintCaps,
    build_taint_summary,
    taint_digest_for,
)

_PROJECT = """\
#include <string.h>
#include <stdint.h>
void copy(uint8_t *dst, const uint8_t *src, size_t n) {
  memcpy(dst, src, n);
}
void parse(uint8_t *out, const uint8_t *in, size_t n) {
  copy(out, in, n);
}
void entry(uint8_t *out, const uint8_t *in, size_t n) {
  parse(out, in, n);
}
"""

_PROJECT_UNREACHABLE = """\
#include <string.h>
#include <stdint.h>
void entry(const uint8_t *in, size_t n) {
  (void)in;
  (void)n;
}
void sink_fn(uint8_t *dst, const uint8_t *src, size_t n) {
  memcpy(dst, src, n);
}
"""


async def _program_map(tmp_path: Path, source: str = _PROJECT):
    """Native map exactly as the parser returns it: no ``entry_points``."""
    (tmp_path / "lib.c").write_text(source, encoding="utf-8")
    return await ProgramModelProvider(token_budget=4000).build(tmp_path)


class _DeclaredRegistry:
    def __init__(self, refs: tuple[TargetRef, ...]) -> None:
        self._refs = refs

    def all_refs(self) -> tuple[TargetRef, ...]:
        return self._refs


class _DeclaredSpec:
    def __init__(self, snapshot_id: str) -> None:
        self.source_snapshot_id = snapshot_id


class _DeclaredIngest:
    """Minimal ingest double: the header declarations a C target really has."""

    def __init__(self, names: list[str], snapshot_id: str = "ingest-snapshot") -> None:
        self.spec = _DeclaredSpec(snapshot_id)
        self.registry = _DeclaredRegistry(tuple(
            TargetRef(
                source_location=f"lib.c:{position + 1}",
                stable_callsite_id=f"decl-{name}",
                enclosing_function="",
                callee_name=name,
                file="lib.c",
                line=None,
                column=None,
                file_hash="",
                source_snapshot_id=snapshot_id,
            )
            for position, name in enumerate(names)
        ))


class TestNoClueBehaviourIsUnchanged:
    async def test_fallback_and_equal_explicit_set_agree_on_findings(
        self, tmp_path: Path,
    ) -> None:
        pm = await _program_map(tmp_path)
        fallback = index_from_ingest_and_map(_DeclaredIngest(["entry"]), pm)
        explicit = index_from_ingest_and_map(
            _DeclaredIngest(["entry"]), pm, taint_entry_names=["entry"],
        )

        assert fallback.taint is not None and explicit.taint is not None
        assert fallback.taint.status == explicit.taint.status == "path_found"
        assert fallback.taint.reason == explicit.taint.reason == ""
        assert fallback.taint.paths_by_callsite == explicit.taint.paths_by_callsite
        assert [path.path_id for path in fallback.taint.paths] == [
            path.path_id for path in explicit.taint.paths
        ]
        # Only the identity fields differ: the basis is explicit here.
        assert fallback.taint.entry_count == 0
        assert fallback.taint.entry_basis_digest == ""
        assert explicit.taint.entry_count == 1
        assert explicit.taint.entry_basis_digest

    async def test_empty_or_non_list_entry_names_mean_no_clue(
        self, tmp_path: Path,
    ) -> None:
        pm = await _program_map(tmp_path)
        reference = index_from_ingest_and_map(_DeclaredIngest(["entry"]), pm)
        assert reference.taint is not None

        for clue in ([], (), "", "   ", 0, 1.5, {"entry": 1}):
            index = index_from_ingest_and_map(
                _DeclaredIngest(["entry"]), pm, taint_entry_names=clue,
            )
            assert index.taint_entry_basis == ()
            assert index.taint is not None
            assert index.taint.entry_count == 0
            assert index.taint.entry_basis_digest == ""
            assert index.taint.status == reference.taint.status
            # The historical anchor is byte-for-byte unchanged without a basis.
            assert index.taint.taint_digest == reference.taint.taint_digest
            assert taint_digest_for(index) == reference.taint.taint_digest

    async def test_no_entry_points_stays_no_entry_points(
        self, tmp_path: Path,
    ) -> None:
        pm = await _program_map(tmp_path)

        index = index_from_ingest_and_map(None, pm, taint_entry_names=[])

        assert index.taint is not None
        assert index.taint.status == "unknown"
        assert index.taint.reason == REASON_NO_ENTRY_POINTS
        assert index.taint.paths == ()

    async def test_unreachable_sink_stays_no_path(self, tmp_path: Path) -> None:
        pm = await _program_map(tmp_path, _PROJECT_UNREACHABLE)

        index = index_from_ingest_and_map(
            _DeclaredIngest(["entry"]), pm, taint_entry_names=["entry"],
        )

        assert index.taint is not None
        assert index.taint.status == "no_path"
        assert index.taint.reason == ""
        assert index.taint.paths == ()


class TestBasisIdentity:
    async def test_different_entry_sets_never_share_a_digest(
        self, tmp_path: Path,
    ) -> None:
        pm = await _program_map(tmp_path)
        entry = index_from_ingest_and_map(
            None, pm, taint_entry_names=["entry"],
        )
        parse = index_from_ingest_and_map(
            None, pm, taint_entry_names=["parse"],
        )

        assert entry.taint is not None and parse.taint is not None
        assert entry.taint.entry_basis_digest != parse.taint.entry_basis_digest
        assert entry.taint.taint_digest != parse.taint.taint_digest
        assert taint_digest_for(entry) != taint_digest_for(parse)
        # Both are real summaries over the same snapshot.
        assert entry.taint.index_digest == parse.taint.index_digest
        assert entry.taint.status == parse.taint.status == "path_found"

    async def test_digest_is_normalization_invariant(self, tmp_path: Path) -> None:
        pm = await _program_map(tmp_path)
        plain = index_from_ingest_and_map(
            None, pm, taint_entry_names=["entry", "parse"],
        )
        noisy = index_from_ingest_and_map(
            None, pm, taint_entry_names=[" parse", "entry", "parse", " "],
        )

        assert noisy.taint_entry_basis == ("entry", "parse")
        assert plain.taint is not None and noisy.taint is not None
        assert plain.taint.taint_digest == noisy.taint.taint_digest

    async def test_all_entries_unresolved_keeps_identity_missing(
        self, tmp_path: Path,
    ) -> None:
        pm = await _program_map(tmp_path)

        index = index_from_ingest_and_map(
            None, pm, taint_entry_names=["not_a_function"],
        )

        assert index.taint is not None
        assert index.taint.status == "unknown"
        assert index.taint.reason == REASON_FUNCTION_IDENTITY_MISSING
        assert index.taint.paths == ()
        assert index.taint.counters["unresolved_entry_names"] == 1


class TestEntryCeiling:
    async def test_above_ceiling_is_budget_exhausted_with_no_paths(
        self, tmp_path: Path,
    ) -> None:
        pm = await _program_map(tmp_path)
        names = [f"entry_{position}" for position in range(MAX_TAINT_ENTRY_NAMES + 1)]

        index = index_from_ingest_and_map(None, pm, taint_entry_names=names)

        assert index.taint is not None
        assert index.taint.status == "budget_exhausted"
        assert index.taint.reason == REASON_BUDGET_PREFIX + "max_entry_names"
        assert index.taint.truncated is True
        assert index.taint.paths == ()
        assert index.taint.paths_by_callsite == {}
        assert index.taint.entry_count == MAX_TAINT_ENTRY_NAMES + 1

    async def test_ceiling_boundary_is_inclusive(self, tmp_path: Path) -> None:
        pm = await _program_map(tmp_path)
        names = [f"entry_{position}" for position in range(MAX_TAINT_ENTRY_NAMES)]

        index = index_from_ingest_and_map(None, pm, taint_entry_names=names)

        assert index.taint is not None
        # Exactly at the ceiling is NOT the new fail-closed branch; it resolves
        # to identity-missing because none of those names exist in the target.
        assert index.taint.reason != REASON_BUDGET_PREFIX + "max_entry_names"
        assert index.taint.status == "unknown"


class TestFrozenBeforeRelease:
    async def test_basis_survives_fact_release_and_digest_check(
        self, tmp_path: Path,
    ) -> None:
        pm = await _program_map(tmp_path)
        index = index_from_ingest_and_map(
            _DeclaredIngest(["entry"]), pm, taint_entry_names=["entry"],
        )

        assert index.source_facts == ()
        assert index.taint_entry_basis == ("entry",)
        assert index.taint is not None
        assert index.taint.status == "path_found"
        assert index.taint.index_digest == index_digest(index)
        assert index.taint.taint_digest == taint_digest_for(index)
        # The guard test's invariant holds: the projection was computed before
        # ``source_facts`` was released.
        late = build_taint_summary(index, program_map=pm)
        assert late.status == "unavailable"

    async def test_budget_exhausted_round_trips_fail_closed(
        self, tmp_path: Path,
    ) -> None:
        pm = await _program_map(tmp_path)
        names = [f"entry_{position}" for position in range(MAX_TAINT_ENTRY_NAMES + 1)]
        index = index_from_ingest_and_map(None, pm, taint_entry_names=names)
        assert index.taint is not None
        assert index.taint.status == "budget_exhausted"

        reused = ensure_taint(index)
        assert reused is index

        # A different cap set invalidates the anchor. With facts released the
        # rebuild is explicit ``unavailable`` -- never a stale copy, never an
        # empty ``no_path``.
        stale = ensure_taint(index, caps=TaintCaps(max_total_paths=7))
        assert stale.taint is not None
        assert stale.taint.status == "unavailable"
        assert stale.taint.reason == REASON_NATIVE_FACTS_UNAVAILABLE
        assert stale.taint.paths == ()
        assert stale.taint.entry_count == MAX_TAINT_ENTRY_NAMES + 1
