"""AUD-18 scope: only functions defined in the declared source files taint.

These tests pin the five fail-closed rows of the file scope and the digest
invariant (same snapshot + different scope MUST NOT share an anchor):

1. no scope key / ``None`` -> historical whole-program projection unchanged;
2. an explicitly empty scope -> ``unavailable`` + ``taint_scope_empty``;
3. a scope naming no defined function -> ``unavailable`` + files missing;
4. a partially missing scope -> the same fail-closed branch;
5. any cap hit -> the existing ``budget_exhausted`` behaviour.

The exclusion test uses TWO files: the scope file reaches its own sink AND
calls a shared utility defined outside the scope. The scoped projection keeps
the in-file sink path and drops the out-of-file one.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from vulnagent.research.program_index import (
    ensure_taint,
    index_from_ingest_and_map,
)
from vulnagent.research.program_model import ProgramModelProvider
from vulnagent.research.taint import (
    REASON_SCOPE_EMPTY,
    REASON_SCOPE_FILES_MISSING,
    TaintCaps,
    build_taint_summary,
    taint_digest_for,
)

_SCOPE_FILE = "format.c"
_UTIL_FILE = "util.c"

_FORMAT_C = """\
#include <string.h>
#include <stdint.h>
void local_copy(uint8_t *dst, const uint8_t *src, size_t n) {
  memcpy(dst, src, n);
}
void parse_format(uint8_t *dst, const uint8_t *src, size_t n) {
  local_copy(dst, src, n);
  shared_copy(dst, src, n);
}
"""

_UTIL_C = """\
#include <string.h>
#include <stdint.h>
void shared_copy(uint8_t *dst, const uint8_t *src, size_t n) {
  memcpy(dst, src, n);
}
"""


async def _pm(tmp_path: Path):
    (tmp_path / _SCOPE_FILE).write_text(_FORMAT_C, encoding="utf-8")
    (tmp_path / _UTIL_FILE).write_text(_UTIL_C, encoding="utf-8")
    pm = await ProgramModelProvider(token_budget=4000).build(tmp_path)
    entry = pm.symbol("parse_format")
    assert entry is not None
    return replace(pm, entry_points=({"name": entry.qualified_name},))


async def _index(tmp_path: Path, **kwargs):
    pm = await _pm(tmp_path)
    return pm, index_from_ingest_and_map(
        None,
        pm,
        source_snapshot_id="snap-scope",
        taint_entry_names=("parse_format",),
        **kwargs,
    )


class TestScopeFailClosed:
    async def test_explicit_empty_scope_is_unavailable_not_wider(
        self, tmp_path: Path,
    ) -> None:
        _, index = await _index(tmp_path, taint_scope_files=[])

        summary = index.taint
        assert summary is not None
        assert summary.status == "unavailable"
        assert summary.reason == REASON_SCOPE_EMPTY
        assert summary.truncated is True
        assert summary.paths == ()
        assert summary.paths_by_callsite == {}
        # Never widened back to the whole program.
        assert summary.counters.get("functions_analyzed") == 0

    async def test_scope_file_missing_is_unavailable(self, tmp_path: Path) -> None:
        _, index = await _index(
            tmp_path, taint_scope_files=("libarchive/archive_missing.c",),
        )

        summary = index.taint
        assert summary is not None
        assert summary.status == "unavailable"
        assert summary.reason == REASON_SCOPE_FILES_MISSING
        assert summary.truncated is True
        assert summary.paths == ()
        assert summary.counters.get("scope_files_missing") == 1

    async def test_partially_missing_scope_is_unavailable(
        self, tmp_path: Path,
    ) -> None:
        _, index = await _index(
            tmp_path,
            taint_scope_files=(_SCOPE_FILE, "libarchive/archive_missing.c"),
        )

        summary = index.taint
        assert summary is not None
        assert summary.status == "unavailable"
        assert summary.reason == REASON_SCOPE_FILES_MISSING
        assert summary.truncated is True
        # The matched file is NOT analysed on its own: that would answer a
        # different question than the request asked.
        assert summary.paths == ()
        assert summary.counters.get("scope_files_missing") == 1

    async def test_scope_caps_still_fail_closed(self, tmp_path: Path) -> None:
        pm, index = await _index(tmp_path, taint_scope_files=(_SCOPE_FILE,))
        summary = build_taint_summary(
            replace(index, source_facts=pm.call_facts),
            program_map=pm,
            caps=TaintCaps(max_steps_per_function=0),
            scope_files=(_SCOPE_FILE,),
        )

        assert summary.status == "budget_exhausted"
        assert summary.reason == "taint_budget_exhausted:max_steps_per_function"
        assert summary.truncated is True
        assert summary.paths == ()
        assert summary.scope_files == (_SCOPE_FILE,)

    async def test_no_cap_hit_keeps_scope_but_budgets_apply(
        self, tmp_path: Path,
    ) -> None:
        pm, index = await _index(tmp_path, taint_scope_files=(_SCOPE_FILE,))
        summary = build_taint_summary(
            replace(index, source_facts=pm.call_facts),
            program_map=pm, scope_files=(_SCOPE_FILE,),
        )

        assert summary.status != "budget_exhausted"
        assert summary.scope_files == (_SCOPE_FILE,)
        assert summary.counters.get("scope_files") == 1
        assert summary.counters.get("scope_defined_functions") == 2


class TestScopeSemantics:
    async def test_scope_drops_out_of_scope_sink_paths(self, tmp_path: Path) -> None:
        pm, scoped = await _index(tmp_path, taint_scope_files=(_SCOPE_FILE,))
        whole = build_taint_summary(
            replace(
                scoped, source_facts=pm.call_facts, taint_scope_files=(),
            ),
            program_map=pm,
        )

        scoped_summary = scoped.taint
        assert scoped_summary is not None
        assert scoped_summary.paths, "the in-scope memcpy must still be reached"
        assert all(
            path.sink.file == _SCOPE_FILE for path in scoped_summary.paths
        )
        # The out-of-scope utility is a real path without the scope; it must
        # disappear from the scoped projection.
        assert any(
            path.sink.file == _UTIL_FILE for path in whole.paths
        )
        assert len(scoped_summary.paths) < len(whole.paths)

    async def test_scope_changes_taint_digest(self, tmp_path: Path) -> None:
        pm, scoped = await _index(tmp_path, taint_scope_files=(_SCOPE_FILE,))
        _, other = await _index(
            tmp_path, taint_scope_files=(_SCOPE_FILE, _UTIL_FILE),
        )

        assert scoped.taint is not None and other.taint is not None
        assert scoped.taint.scope_basis_digest
        assert scoped.taint.taint_digest != other.taint.taint_digest
        # Same snapshot, different scope: no cross-hit from ``ensure_taint``.
        assert taint_digest_for(scoped) != taint_digest_for(other)

    async def test_no_scope_keeps_historical_projection(self, tmp_path: Path) -> None:
        _, index = await _index(tmp_path)

        summary = index.taint
        assert summary is not None
        assert summary.scope_basis_digest == ""
        assert summary.scope_files == ()
        assert index.taint_scope_files == ()
        assert summary.taint_digest == taint_digest_for(index)

    async def test_ensure_taint_reuses_frozen_scope_after_fact_release(
        self, tmp_path: Path,
    ) -> None:
        _, index = await _index(tmp_path, taint_scope_files=(_SCOPE_FILE,))

        assert index.source_facts == ()
        assert index.taint_scope_files == (_SCOPE_FILE,)
        reused = ensure_taint(index)
        assert reused is index

    async def test_scope_path_round_trips_to_intake_producer(self) -> None:
        from vulnagent.automation.harness_lifecycle import (
            intake_metadata_with_taint_entries,
            profile_taint_scope_files,
        )

        metadata = intake_metadata_with_taint_entries("libarchive-3.9.0", {})
        assert metadata["taint_entry_names"]
        scope = metadata["taint_scope_files"]
        assert isinstance(scope, list) and scope
        assert scope == list(profile_taint_scope_files("libarchive-3.9.0"))
        assert all(path.endswith(".c") for path in scope)
