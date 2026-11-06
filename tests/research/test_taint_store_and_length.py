"""AUD-15 T11/T12: indexed stores and length-driven ``memcpy`` (annotation only).

T11 (checklist A2): ``out[i] = tainted`` is a ``write``-tier lead whose subtype
is ``array_index_write``. The subtype is selected from the parser's
``write_targets`` -- an index expression MUST exist -- never from a function
name, and it is never added to the dangerous-call catalog.

T12 (checklist A7): ``s->len = n; ... memcpy(s->buf, src, s->len)`` produces a
``write`` path with a readable ``field_write`` step and an explicit length
argument (``driven_by="length_argument"``, ``argument_index=2``, ``field="s->len"``).
A constant length or an unsourced field must stay ``no_path``.

Fail-closed: a budget hit still reports ``taint_budget_exhausted:<counter>``.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from vulnagent.research.hypothesis_generator import build_pre_execution_hypothesis_set
from vulnagent.research.program_index import index_from_ingest_and_map
from vulnagent.research.program_model import ProgramModelProvider
from vulnagent.research.reachability import ReachabilitySummary
from vulnagent.research.sink_catalog import (
    ARRAY_INDEX_READ,
    ARRAY_INDEX_WRITE,
    DANGEROUS_SINKS,
    SINK_BY_NAME,
)
from vulnagent.research.taint import TaintCaps

# ---------------------------------------------------------------------------
# T11 fixture (line numbers are asserted verbatim).
# ---------------------------------------------------------------------------

_STORE = """\
#include <string.h>
#include <stdint.h>
void write_out(int *out, int x, const uint8_t *src, uint8_t *dst) {
  out[0] = x;
  memcpy(dst, src, 8);
}
void entry(int *out, int x, const uint8_t *src, uint8_t *dst) {
  write_out(out, x, src, dst);
}
"""

_STORE_LINE = 4
_STORE_MEMCPY_LINE = 5

# ---------------------------------------------------------------------------
# T11 companion (checklist A2): an indexed read stays in its own ``read`` tier.
# ---------------------------------------------------------------------------

_INDEXED_READ = """\
#include <string.h>
#include <stdint.h>
void sink_read(uint8_t *dst, uint8_t *src) {
  uint8_t y = src[0];
  memcpy(dst, y, 1);
}
void entry(uint8_t *out, uint8_t *in) {
  sink_read(out, in);
}
"""

_INDEXED_READ_LINE = 5

# ---------------------------------------------------------------------------
# T12 positive fixture: entry -> parse -> copy -> memcpy, dest and len as fields.
# ---------------------------------------------------------------------------

_FIELD_DRIVEN = """\
#include <string.h>
#include <stdint.h>
typedef struct {
  size_t len;
  uint8_t buf[16];
} ctx_t;
void copy(ctx_t *s, const uint8_t *src) {
  memcpy(s->buf, src, s->len);
}
void parse(ctx_t *s, const uint8_t *in, size_t n) {
  s->len = n;
  copy(s, in);
}
void entry(const uint8_t *in, size_t n) {
  ctx_t s;
  parse(&s, in, n);
}
"""

_MEMCPY_LINE = 8
_FIELD_WRITE_LINE = 11
_PARSE_CALL_LINE = 12
_ENTRY_CALL_LINE = 16

# ---------------------------------------------------------------------------
# T12 companion (checklist A7): local ``char buf[16]`` destination, length from
# a written struct field (size is provable from the local array declaration).
# ---------------------------------------------------------------------------

_FIELD_LENGTH_LOCAL = """\
#include <string.h>
#include <stdint.h>
typedef struct { size_t len; } meta_t;
void copy(meta_t *s, const uint8_t *src) {
  char buf[16];
  memcpy(buf, src, s->len);
}
void parse(meta_t *s, const uint8_t *in, size_t n) {
  s->len = n;
  copy(s, in);
}
void entry(const uint8_t *in, size_t n) {
  meta_t s;
  parse(&s, in, n);
}
"""

_LOCAL_MEMCPY_LINE = 6

# ---------------------------------------------------------------------------
# T12 negative fixtures.
# ---------------------------------------------------------------------------

_CONSTANT_LENGTH = """\
#include <string.h>
void sink_only(uint8_t *dst) {
  char buf[16];
  memcpy(buf, "fixed", 4);
}
void entry(uint8_t *out) {
  sink_only(out);
}
"""

_UNSOURCED_FIELD = """\
#include <string.h>
typedef struct { size_t len; } meta_t;
void sink_only(uint8_t *dst) {
  char buf[16];
  meta_t m;
  m.len = 4;
  memcpy(buf, "fixed", m.len);
}
void entry(uint8_t *out) {
  sink_only(out);
}
"""

# ---------------------------------------------------------------------------
# Budget fixture: two indexed stores from one source exhaust the per-source cap.
# ---------------------------------------------------------------------------

_BUDGET_STORES = """\
#include <string.h>
#include <stdint.h>
void write_out(int *out, int x, const uint8_t *src, uint8_t *dst) {
  out[0] = x;
  out[1] = x;
  memcpy(dst, src, 8);
}
void entry(int *out, int x, const uint8_t *src, uint8_t *dst) {
  write_out(out, x, src, dst);
}
"""


async def _index(tmp_path: Path, source: str, *, name: str, taint_caps=None):
    root = tmp_path / name / "src"
    root.mkdir(parents=True)
    (root / "lib.c").write_text(source, encoding="utf-8")
    pm = await ProgramModelProvider(token_budget=4000).build(root)
    entry = pm.symbol("entry")
    assert entry is not None
    pm = replace(pm, entry_points=({"name": entry.qualified_name},))
    return index_from_ingest_and_map(None, pm, taint_caps=taint_caps)


def _reachable_memcpy() -> ReachabilitySummary:
    return ReachabilitySummary(
        status="classified",
        reachable_sinks=("memcpy",),
        sink_count=1,
    )


def _memcpy_callsite(index, *, function_contains: str = ""):
    matches = [
        ref for ref in index.call_sites
        if ref.callee_name.casefold() == "memcpy"
        and function_contains in (ref.enclosing_function or "")
    ]
    assert len(matches) == 1
    return matches[0]


def _hypotheses(index):
    return build_pre_execution_hypothesis_set(
        index, run_id="t11-t12", reachability=_reachable_memcpy(),
    )


class TestArrayIndexWriteSubtype:
    async def test_indexed_store_is_a_write_tier_array_index_write(
        self, tmp_path: Path,
    ) -> None:
        index = await _index(tmp_path, _STORE, name="store")
        summary = index.taint
        assert summary is not None

        store_paths = [
            path for path in summary.paths
            if path.sink.subtype == ARRAY_INDEX_WRITE
        ]
        assert len(store_paths) == 1
        path = store_paths[0]
        assert path.sink.tier == "write"
        assert path.sink.sink_name == ARRAY_INDEX_WRITE
        assert path.sink.cwe == "CWE-787"
        assert path.sink.line == _STORE_LINE
        # An assignment store has no real call site; the synthetic id proves
        # the path was built from the assignment fact, not a call name match.
        assert path.sink.callsite_id.startswith("store:")
        assert path.sink.driven_by == "indexed_store"
        # The parser recorded an actual index expression (``out[0]``).
        assert path.sink.field == "out[0]"
        assert path.sink.argument_index is None
        assert path.steps[-1].kind == "index_write"
        assert path.steps[-1].line == _STORE_LINE
        # entry -> write_out is one cross-procedure edge.
        assert path.path_len == 1

    async def test_indexed_read_lands_in_the_separate_read_tier(
        self, tmp_path: Path,
    ) -> None:
        index = await _index(tmp_path, _INDEXED_READ, name="indexed-read")
        summary = index.taint
        assert summary is not None

        write_paths = [
            path for path in summary.paths if path.sink.tier == "write"
        ]
        read_paths = [
            path for path in summary.paths if path.sink.tier == "read"
        ]
        # ``y = src[0]`` feeds the memcpy source argument. AUD-20 makes the
        # indexed load itself a read-tier sink, so this fixture now has TWO
        # read paths: the ``memcpy`` source argument and ``src[0]``.
        assert len(write_paths) == 1
        assert len(read_paths) == 2
        memcpy_reads = [
            path for path in read_paths if path.sink.subtype == "memcpy_dst"
        ]
        indexed_reads = [
            path for path in read_paths if path.sink.subtype == ARRAY_INDEX_READ
        ]
        assert len(memcpy_reads) == 1
        assert memcpy_reads[0].sink.line == _INDEXED_READ_LINE
        assert memcpy_reads[0].steps[-1].kind == "call_arg"
        assert len(indexed_reads) == 1
        # ``uint8_t y = src[0];`` is one line above the ``memcpy``.
        assert indexed_reads[0].sink.line == _INDEXED_READ_LINE - 1
        assert indexed_reads[0].sink.cwe == "CWE-125"
        assert indexed_reads[0].sink.callsite_id.startswith("index:")
        assert indexed_reads[0].steps[-1].kind == "index_read"

        callsite = _memcpy_callsite(index, function_contains="sink_read")
        assert summary.paths_by_callsite[callsite.stable_callsite_id] == "path_found"

    def test_subtype_is_not_a_second_dangerous_name_list(self) -> None:
        # ``array_index_write`` is a shape label under the existing write tier;
        # the dangerous-call catalog stays the only authority and has no entry
        # for it (so no function can be treated as this sink by name).
        assert ARRAY_INDEX_WRITE not in SINK_BY_NAME
        assert ARRAY_INDEX_WRITE not in {sink.name for sink in DANGEROUS_SINKS}
        assert ARRAY_INDEX_WRITE not in {sink.subtype for sink in DANGEROUS_SINKS}
        assert SINK_BY_NAME["memcpy"].subtype == "memcpy_dst"
        assert SINK_BY_NAME["memcpy"].tier == "write"

    async def test_candidate_carries_the_store_subtype_as_annotation(
        self, tmp_path: Path,
    ) -> None:
        index = await _index(tmp_path, _STORE, name="store-annotation")
        callsite = _memcpy_callsite(index, function_contains="write_out")
        result = _hypotheses(index)

        hypothesis = next(
            h for h in result.hypotheses
            if h.callsite_id == callsite.stable_callsite_id
        )
        # Visible on the candidate, but only as annotation.
        assert hypothesis.store_subtypes == (ARRAY_INDEX_WRITE,)
        assert hypothesis.sink_subtype == "memcpy_dst"
        assert hypothesis.taint_status == "path_found"
        ref = next(
            r for r in result.evidence_refs
            if r["callsite_id"] == callsite.stable_callsite_id
        )
        assert ref["taint"]["store_subtypes"] == [ARRAY_INDEX_WRITE]
        assert ref["taint"]["sink_subtype"] == "memcpy_dst"

        # Keep/drop is identical without the annotation: the store subtype
        # never filters a lead.
        plain = build_pre_execution_hypothesis_set(
            index, run_id="plain", reachability=_reachable_memcpy(),
        )
        assert [h.callsite_id for h in plain.hypotheses] == [
            h.callsite_id for h in result.hypotheses
        ]


class TestLengthDrivenMemcpy:
    async def test_three_layer_field_driven_copy_reports_one_write_path(
        self, tmp_path: Path,
    ) -> None:
        index = await _index(tmp_path, _FIELD_DRIVEN, name="field-driven")
        summary = index.taint
        assert summary is not None

        write_paths = [
            path for path in summary.paths if path.sink.tier == "write"
        ]
        assert len(write_paths) == 1
        path = write_paths[0]
        assert path.sink.sink_name == "memcpy"
        assert path.sink.subtype == "memcpy_dst"
        assert path.sink.cwe == "CWE-119"
        # Explanation fields: which shape drove it, which argument, which field.
        assert path.sink.driven_by == "length_argument"
        assert path.sink.argument_index == 2
        assert path.sink.field == "s->len"
        assert path.sink.line == _MEMCPY_LINE
        assert path.source.kind == "entry_param_length"
        assert path.path_len == 3
        # Readable step order: the field write really sits between the calls.
        assert [(step.kind, step.function, step.line) for step in path.steps] == [
            ("call_arg", "lib.entry", _ENTRY_CALL_LINE),
            ("field_write", "lib.parse", _FIELD_WRITE_LINE),
            ("call_arg", "lib.parse", _PARSE_CALL_LINE),
            ("call_arg", "lib.copy", _MEMCPY_LINE),
        ]

        callsite = _memcpy_callsite(index, function_contains="copy")
        assert summary.paths_by_callsite[callsite.stable_callsite_id] == "path_found"
        hypothesis = next(
            h for h in _hypotheses(index).hypotheses
            if h.callsite_id == callsite.stable_callsite_id
        )
        assert hypothesis.taint_status == "path_found"
        assert hypothesis.sink_subtype == "memcpy_dst"

    async def test_field_length_into_local_array_is_length_driven(
        self, tmp_path: Path,
    ) -> None:
        index = await _index(tmp_path, _FIELD_LENGTH_LOCAL, name="local-array")
        summary = index.taint
        assert summary is not None

        write_paths = [
            path for path in summary.paths if path.sink.tier == "write"
        ]
        assert len(write_paths) == 1
        path = write_paths[0]
        # The destination is a local ``char buf[16]`` (provable size); the
        # length field is what makes the copy dangerous.
        assert path.sink.driven_by == "length_argument"
        assert path.sink.argument_index == 2
        assert path.sink.field == "s->len"
        assert path.sink.line == _LOCAL_MEMCPY_LINE
        assert [step.kind for step in path.steps] == [
            "call_arg", "field_write", "call_arg", "call_arg",
        ]

    async def test_constant_length_is_no_path(self, tmp_path: Path) -> None:
        index = await _index(tmp_path, _CONSTANT_LENGTH, name="constant-length")
        summary = index.taint
        assert summary is not None

        callsite = _memcpy_callsite(index, function_contains="sink_only")
        assert summary.paths == ()
        assert summary.status == "no_path"
        assert summary.paths_by_callsite[callsite.stable_callsite_id] == "no_path"

    async def test_unsourced_field_length_is_no_path(self, tmp_path: Path) -> None:
        index = await _index(tmp_path, _UNSOURCED_FIELD, name="unsourced-field")
        summary = index.taint
        assert summary is not None

        callsite = _memcpy_callsite(index, function_contains="sink_only")
        assert summary.paths == ()
        assert summary.status == "no_path"
        assert summary.paths_by_callsite[callsite.stable_callsite_id] == "no_path"


class TestBudgetStillFailsClosed:
    async def test_store_paths_hit_the_counter_and_never_degrade_to_no_path(
        self, tmp_path: Path,
    ) -> None:
        index = await _index(
            tmp_path, _BUDGET_STORES, name="budget",
            taint_caps=TaintCaps(max_paths_per_source=1),
        )
        summary = index.taint
        assert summary is not None

        assert summary.status == "budget_exhausted"
        assert summary.reason == "taint_budget_exhausted:max_paths_per_source"
        assert summary.truncated is True
        # Only the two indexed stores from entry's ``x`` can reach this counter
        # twice: without them every source produces at most one path, so the
        # ``max_paths_per_source`` reason proves store paths are counted.
        assert summary.paths == ()
        callsite = _memcpy_callsite(index, function_contains="write_out")
        assert summary.paths_by_callsite[callsite.stable_callsite_id] == (
            "budget_exhausted"
        )
        assert summary.paths_by_callsite[callsite.stable_callsite_id] != "no_path"

        hypothesis = next(
            h for h in _hypotheses(index).hypotheses
            if h.callsite_id == callsite.stable_callsite_id
        )
        assert hypothesis.taint_status == "budget_exhausted"
        assert hypothesis.taint_reason == summary.reason
        assert hypothesis.taint_path == ()


# ---------------------------------------------------------------------------
# AUD-28: equivalent routes to one sink fold into one representative path.
# ---------------------------------------------------------------------------

_MERGE = """\
#include <stdint.h>
void sink(uint8_t *dst, uint8_t *src) {
  uint8_t y = *dst;
  dst[0] = y;
}
void via_a(uint8_t *dst, uint8_t *src) {
  sink(dst, src);
}
void via_b(uint8_t *dst, uint8_t *src) {
  sink(dst, src);
}
void entry(uint8_t *dst, uint8_t *src) {
  sink(dst, src);
  via_a(dst, src);
  via_b(dst, src);
}
"""

_MERGE_STORE_LINE = 4


class TestEquivalentPathMerge:
    """AUD-28: same (source identity, sink function/location, hazard class)
    keeps one shortest path; every folded ``path_id`` stays recoverable."""

    async def test_three_routes_fold_into_the_shortest_representative(
        self, tmp_path: Path,
    ) -> None:
        index = await _index(tmp_path, _MERGE, name="merge")
        summary = index.taint
        assert summary is not None

        store_paths = [
            path for path in summary.paths
            if path.sink.subtype == ARRAY_INDEX_WRITE
        ]
        assert summary.status == "path_found"
        assert len(store_paths) == 1
        assert summary.counters["paths"] == 1
        # Three real routes were emitted; two are folded, not discarded.
        assert summary.counters["paths_visited"] == 3
        assert summary.counters["paths_merged"] == 2

        representative = store_paths[0]
        assert representative.sink.function.endswith("sink")
        assert representative.sink.line == _MERGE_STORE_LINE
        # The direct entry -> sink route is the shortest one (one edge).
        assert representative.path_len == 1
        folded = summary.merged_path_ids[representative.path_id]
        assert len(folded) == 2
        assert representative.path_id not in folded
        assert len(set(folded)) == 2
        assert all(len(item) == 16 for item in folded)
