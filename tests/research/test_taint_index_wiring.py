"""AUD-15 T5: taint is computed at index time, before facts are released.

Guard intent: ``index_from_ingest_and_map`` frees ``source_facts`` to bound
long-running memory. If ``build_taint_summary`` were moved below that final
``replace(..., source_facts=())``, every production index would silently report
``unavailable``. ``test_production_index_is_not_unavailable`` is that guard;
``test_late_build_after_release_is_unavailable`` reproduces the red condition
without moving production code.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from vulnagent.research.program_index import (
    ensure_taint,
    index_digest,
    index_from_ingest_and_map,
)
from vulnagent.research.program_model import ProgramModelProvider
from vulnagent.research.target_ref import TargetRef
from vulnagent.research.taint import (
    REASON_NATIVE_FACTS_UNAVAILABLE,
    REASON_NO_ENTRY_POINTS,
    TaintCaps,
    build_taint_summary,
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

#: Same two functions, but the public entry never reaches the sink function:
#: the "entry exists, source/sink unreachable" state must stay ``no_path``.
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


async def _bare_program_map(tmp_path: Path):
    """Native map exactly as the parser returns it: no ``entry_points``."""
    (tmp_path / "lib.c").write_text(_PROJECT, encoding="utf-8")
    return await ProgramModelProvider(token_budget=4000).build(tmp_path)


async def _program_map(tmp_path: Path):
    pm = await _bare_program_map(tmp_path)
    entry = pm.symbol("entry")
    assert entry is not None
    return replace(pm, entry_points=({"name": entry.qualified_name},))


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


class TestIndexTimeWiring:
    async def test_production_index_is_not_unavailable(self, tmp_path: Path) -> None:
        # GUARD: this turns RED if the taint call is moved after the final
        # ``source_facts=()`` replace -- the builder would then see no facts.
        pm = await _program_map(tmp_path)
        index = index_from_ingest_and_map(None, pm)

        assert index.taint is not None
        assert index.taint.status == "path_found"
        assert index.taint.reason == ""
        assert any(path.sink.tier == "write" for path in index.taint.paths)
        # Facts are still released after the projection is frozen.
        assert index.source_facts == ()
        assert index.taint.index_digest == index_digest(index)

    async def test_late_build_after_release_is_unavailable(self, tmp_path: Path) -> None:
        """Reproduce the mis-wiring outcome the guard above protects against."""
        pm = await _program_map(tmp_path)
        index = index_from_ingest_and_map(None, pm)

        late = build_taint_summary(index, program_map=pm)

        assert late.status == "unavailable"
        assert late.reason == REASON_NATIVE_FACTS_UNAVAILABLE
        assert late.paths == ()

    async def test_budget_hit_still_produces_a_usable_index(self, tmp_path: Path) -> None:
        pm = await _program_map(tmp_path)
        index = index_from_ingest_and_map(
            None, pm, taint_caps=TaintCaps(max_functions=1),
        )

        # The index itself succeeds; only the taint projection is budgeted.
        assert index.call_sites
        assert index.reachability is not None
        assert index.source_facts == ()
        assert index.taint is not None
        assert index.taint.status == "budget_exhausted"
        assert index.taint.reason == "taint_budget_exhausted:max_functions"
        assert index.taint.truncated is True


class TestDeclaredEntryFallback:
    """C targets have no ``entry_points``; the index still holds declarations.

    Guard intent: ``build_taint_summary`` used to read only
    ``ProgramMap.entry_points``, which the native parser leaves empty for C.
    Every real target therefore reported ``no_entry_points`` even though
    ``TargetIngestor`` had admitted hundreds of declared APIs. The three tests
    below pin the three states apart: declared entries produce paths, no
    declaration at all stays ``no_entry_points``, and a declaration whose sink
    is unreachable stays ``no_path``.
    """

    async def test_declared_entries_produce_paths_without_entry_points(
        self, tmp_path: Path,
    ) -> None:
        pm = await _bare_program_map(tmp_path)
        assert pm.entry_points == ()

        index = index_from_ingest_and_map(_DeclaredIngest(["entry"]), pm)

        assert index.entry_api_names == ("entry",)
        assert index.taint is not None
        assert index.taint.status == "path_found"
        assert index.taint.reason == ""
        assert any(path.sink.tier == "write" for path in index.taint.paths)

    async def test_no_declaration_and_no_entry_points_stays_no_entry_points(
        self, tmp_path: Path,
    ) -> None:
        pm = await _bare_program_map(tmp_path)

        index = index_from_ingest_and_map(None, pm)

        assert index.taint is not None
        assert index.taint.status == "unknown"
        assert index.taint.reason == REASON_NO_ENTRY_POINTS
        assert index.taint.paths == ()

    async def test_declared_entry_with_unreachable_sink_is_no_path(
        self, tmp_path: Path,
    ) -> None:
        (tmp_path / "lib.c").write_text(_PROJECT_UNREACHABLE, encoding="utf-8")
        pm = await ProgramModelProvider(token_budget=4000).build(tmp_path)

        index = index_from_ingest_and_map(_DeclaredIngest(["entry"]), pm)

        assert index.taint is not None
        assert index.taint.status == "no_path"
        assert index.taint.reason == ""
        assert index.taint.paths == ()


class TestEnsureTaintCache:
    async def test_matching_digest_reuses_the_cached_summary(
        self, tmp_path: Path,
    ) -> None:
        pm = await _program_map(tmp_path)
        index = index_from_ingest_and_map(None, pm)

        reused = ensure_taint(index)

        assert reused is index
        assert reused.taint is index.taint

    async def test_stale_identity_after_facts_released_fails_closed(
        self, tmp_path: Path,
    ) -> None:
        pm = await _program_map(tmp_path)
        index = index_from_ingest_and_map(None, pm)

        stale = replace(index, source_snapshot_id="other-snapshot")
        refreshed = ensure_taint(stale)

        assert refreshed is not stale
        assert refreshed.taint is not None
        # No raw facts remain, so recomputation is explicit, never a stale copy
        # and never a guessed path.
        assert refreshed.taint.status == "unavailable"
        assert refreshed.taint.reason == REASON_NATIVE_FACTS_UNAVAILABLE
        assert index.taint.status == "path_found"
