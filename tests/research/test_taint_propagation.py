"""AUD-15 T4: real cross-procedure propagation on a three-layer C project.

``entry -> parse -> copy -> memcpy`` is parsed by the real native parser and
folded into one ``ProgramIndex``. The summary must report exactly ONE write
path whose steps are the three call-argument edges, in order. A ``read`` lead
is present but deferred (tier order), and a global-variable flow is reported
with ``via_global=True`` + ``confidence="low"``.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from vulnagent.research.program_index import index_from_ingest_and_map
from vulnagent.research.program_model import ProgramMap, ProgramModelProvider
from vulnagent.research.taint import TAINT_SCOPE, TaintCaps, build_taint_summary

# Line numbers below are asserted verbatim, so keep this fixture stable.
_PROJECT = """\
#include <string.h>
#include <stdint.h>
static const uint8_t *g_cur;
static uint8_t g_buf[64];
void copy(uint8_t *dst, const uint8_t *src, size_t n) {
  memcpy(dst, src, n);
}
static uint8_t *passthrough(const uint8_t *in) {
  return (uint8_t *)in;
}
void parse(uint8_t *out, const uint8_t *in, size_t n, size_t off) {
  copy(out, in + off, n);
}
void clear_global(void) {
  g_cur = 0;
}
void load_global(const uint8_t *in) {
  g_cur = in;
}
void store_global(size_t n) {
  memcpy(g_buf, g_cur, n);
}
void entry(uint8_t *out, const uint8_t *in, size_t n) {
  passthrough(in);
  parse(out, in, n, 0);
  clear_global();
  load_global(in);
  store_global(n);
}
"""

_ENTRY_CALL_LINE = 25
_PARSE_CALL_LINE = 12
_COPY_CALL_LINE = 6
_GLOBAL_SINK_LINE = 21
_STORE_CALL_LINE = 28


async def _index_for(
    tmp_path: Path, source: str, filename: str = "lib.c",
) -> tuple[ProgramMap, object]:
    (tmp_path / filename).write_text(source, encoding="utf-8")
    pm = await ProgramModelProvider(token_budget=4000).build(tmp_path)
    entry = pm.symbol("entry")
    assert entry is not None, "the parser must locate the synthetic entry"
    pm = replace(pm, entry_points=({"name": entry.qualified_name},))
    index = index_from_ingest_and_map(None, pm)
    # ``index_from_ingest_and_map`` clears source_facts after materializing
    # bounded contexts; T4 reads the same immutable facts tuple.
    return pm, replace(index, source_facts=pm.call_facts)


def _callsite_id(index, *, line: int, function: str) -> str:
    for ref in index.call_sites:
        if ref.line == line and ref.enclosing_function == function:
            return ref.stable_callsite_id
    raise AssertionError(f"no indexed callsite at {function}:{line}")


class TestThreeLayerPropagation:
    async def test_one_write_path_with_complete_step_order(self, tmp_path: Path) -> None:
        pm, index = await _index_for(tmp_path, _PROJECT)
        summary = build_taint_summary(index, program_map=pm)

        write_paths = [path for path in summary.paths if path.sink.tier == "write"]
        assert len(write_paths) == 1
        path = write_paths[0]
        assert path.sink.sink_name == "memcpy"
        assert path.sink.function.endswith("copy")
        assert path.path_len == 3
        assert path.control_status == "unknown"
        assert path.confidence == "medium"
        # Step order is the real call chain, not a name-level shortcut.
        assert [(step.kind, step.function, step.line) for step in path.steps] == [
            ("call_arg", "lib.entry", _ENTRY_CALL_LINE),
            ("call_arg", "lib.parse", _PARSE_CALL_LINE),
            ("call_arg", "lib.copy", _COPY_CALL_LINE),
        ]
        assert path.source.kind == "entry_param_buffer"
        assert path.source.name == "out"
        # The source is the entry parameter; the sink is a CANDIDATE lead only.
        assert summary.status == "path_found"
        assert summary.scope == TAINT_SCOPE
        assert summary.paths_by_callsite[path.sink.callsite_id] == "path_found"

    async def test_bottom_up_substitution_moves_the_witness_upstream(
        self, tmp_path: Path,
    ) -> None:
        pm, index = await _index_for(tmp_path, _PROJECT)
        summary = build_taint_summary(index, program_map=pm)

        sink_id = _callsite_id(index, line=_COPY_CALL_LINE, function="lib.copy")
        # copy sees the sink directly; parse and entry receive it only through
        # the callee summaries (callees must be summarised first).
        assert summary.summary_table["lib.copy"].direct_sinks == (sink_id,)
        assert (0, sink_id, "write") in summary.summary_table["lib.parse"].param_to_sinks
        assert (0, sink_id, "write") in summary.summary_table["lib.entry"].param_to_sinks


class TestReadTierDeferral:
    async def test_read_path_exists_but_is_never_a_write(self, tmp_path: Path) -> None:
        pm, index = await _index_for(tmp_path, _PROJECT)
        summary = build_taint_summary(index, program_map=pm)

        read_paths = [path for path in summary.paths if path.sink.tier == "read"]
        assert read_paths, "the src argument of memcpy is a read lead"
        assert all(path.sink.sink_name == "memcpy" for path in read_paths)
        # The read lead never masquerades as a write path.
        assert not [
            path for path in summary.paths
            if path.sink.tier == "write" and path.source.name != "out"
        ]

    async def test_read_is_dropped_before_write_when_total_budget_is_tight(
        self, tmp_path: Path,
    ) -> None:
        pm, index = await _index_for(tmp_path, _PROJECT)
        summary = build_taint_summary(
            index, program_map=pm, caps=TaintCaps(max_total_paths=1)
        )

        assert summary.status == "path_found"
        assert [path.sink.tier for path in summary.paths] == ["write"]


class TestGlobalFlow:
    async def test_global_flow_is_low_trust_and_bounded(self, tmp_path: Path) -> None:
        pm, index = await _index_for(tmp_path, _PROJECT)
        summary = build_taint_summary(index, program_map=pm)

        global_paths = [
            path for path in summary.paths
            if any(step.kind == "global" for step in path.steps)
        ]
        assert global_paths, "g_cur is written by two functions and read by a sink"
        path = global_paths[0]
        assert path.confidence == "low"
        assert path.sink.line == _GLOBAL_SINK_LINE
        assert path.sink.function == "lib.store_global"
        assert [(step.kind, step.function) for step in path.steps] == [
            ("call_arg", "lib.entry"),
            ("global", "lib.store_global"),
            ("call_arg", "lib.store_global"),
        ]
        assert all(
            step.via_global
            for step in path.steps
            if step.kind in {"global", "call_arg"} and step.function == "lib.store_global"
        )
        assert 0 < summary.counters["global_flows"] <= TaintCaps().max_global_flows
        # The global flow is a read lead, never a write path.
        assert path.sink.tier == "read"


class TestReachableButNoFlow:
    _NO_FLOW = """\
#include <string.h>
#include <stdint.h>
void sink_only(uint8_t *dst, const uint8_t *src, size_t n) {
  memcpy(dst, src, n);
}
void entry(uint8_t *out, size_t n) {
  sink_only(0, 0, n);
}
"""

    async def test_reachable_function_without_data_flow_is_no_path(
        self, tmp_path: Path,
    ) -> None:
        pm, index = await _index_for(tmp_path, self._NO_FLOW)
        summary = build_taint_summary(index, program_map=pm)

        sink_id = _callsite_id(index, line=4, function="lib.sink_only")
        assert summary.status == "no_path"
        assert summary.reason == ""
        assert summary.paths == ()
        assert summary.paths_by_callsite[sink_id] == "no_path"
        # The lead surface is preserved: the reachable sink stays indexed and
        # summarised even though no path reaches it.
        assert sink_id in summary.summary_table["lib.sink_only"].direct_sinks


class TestCppConstructorPropagation:
    """W2: a direct-initialisation declaration is a taint-propagating fact."""

    _CONSTRUCTOR = """\
#include <string.h>
#include <string>
void entry(char *dst, const char *data, unsigned size) {
  std::string data_string(data, size);
  memcpy(dst, data_string.c_str(), size);
}
"""

    async def test_constructor_argument_taints_the_object(self, tmp_path: Path) -> None:
        pm, index = await _index_for(tmp_path, self._CONSTRUCTOR, filename="lib.cpp")
        summary = build_taint_summary(index, program_map=pm)

        assert summary.status == "path_found"
        paths = [
            path for path in summary.paths
            if path.sink.sink_name == "memcpy" and path.source.name == "data"
        ]
        assert paths, "data -> data_string(constructor) -> memcpy(src) must reach the sink"
        path = paths[0]
        # The step proves the flow went through the declaration fact, not a
        # coincidental name match on the argument list.
        assert (path.steps[0].kind, path.steps[0].line) == ("assign", 4)
        assert "data_string" in path.steps[0].expression

