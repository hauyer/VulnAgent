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
from vulnagent.research.taint import (
    REASON_NATIVE_FACTS_UNAVAILABLE,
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


async def _program_map(tmp_path: Path):
    (tmp_path / "lib.c").write_text(_PROJECT, encoding="utf-8")
    pm = await ProgramModelProvider(token_budget=4000).build(tmp_path)
    entry = pm.symbol("entry")
    assert entry is not None
    return replace(pm, entry_points=({"name": entry.qualified_name},))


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
