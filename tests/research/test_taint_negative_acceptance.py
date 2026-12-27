"""AUD-15 T9: negative acceptance for the taint annotation.

Every check here is a *failure door*: it must stay green precisely because the
analysis refuses to over-claim. If a future change makes N1 report
``path_found`` / ``unknown``, N2 stay ``no_path``, or lets ``taint_status``
filter a lead, these tests fail.

N1 失败判据：该 callsite 报 ``path_found`` 或 ``unknown``，或对应假设被移除 ⇒ 测试失败。
N2 失败判据：改形参后该 callsite 仍报 ``no_path`` ⇒ 测试失败。
"""

from __future__ import annotations

import ast
from dataclasses import replace
from pathlib import Path

from vulnagent.research import taint as taint_module
from vulnagent.research.hypothesis_generator import build_pre_execution_hypothesis_set
from vulnagent.research.program_index import index_from_ingest_and_map
from vulnagent.research.program_model import ProgramModelProvider
from vulnagent.research.reachability import ReachabilitySummary
from vulnagent.research.taint import TaintCaps

#: Named exemptions for taint_status filtering. The contract requires this to
#: stay empty: no callsite may be discarded because of its taint status.
_TAINT_STATUS_FILTER_EXEMPT: dict[str, str] = {}

_FIXED_ARGS = """\
#include <string.h>
#include <stdint.h>
void sink_only(uint8_t *dst) {
  uint8_t buf[8];
  memcpy(buf, "fixed", 4);
}
void entry(uint8_t *out) {
  sink_only(out);
}
"""

_PARAM_FLOW = """\
#include <string.h>
#include <stdint.h>
void sink_only(uint8_t *dst, const uint8_t *src) {
  memcpy(dst, src, 4);
}
void entry(uint8_t *out, const uint8_t *in) {
  sink_only(out, in);
}
"""

_TWO_SINKS = """\
#include <string.h>
#include <stdint.h>
void sink_a(uint8_t *dst, const uint8_t *src) {
  memcpy(dst, src, 4);
}
void sink_b(uint8_t *dst, const uint8_t *src) {
  memcpy(dst, src, 4);
}
void entry(uint8_t *out_a, const uint8_t *in_a, uint8_t *out_b, const uint8_t *in_b) {
  sink_a(out_a, in_a);
  sink_b(out_b, in_b);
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


async def test_n1_fixed_args_yield_no_path_but_keep_the_hypothesis(
    tmp_path: Path,
) -> None:
    """N1 失败判据：path_found/unknown 或假设被移除即失败。"""
    index = await _index(tmp_path, _FIXED_ARGS, name="n1")
    summary = index.taint
    assert summary is not None
    callsite = _memcpy_callsite(index, function_contains="sink_only")

    assert summary.paths_by_callsite[callsite.stable_callsite_id] == "no_path"
    assert callsite.stable_callsite_id not in {
        path.sink.callsite_id for path in summary.paths
    }

    result = build_pre_execution_hypothesis_set(
        index, run_id="n1", reachability=_reachable_memcpy(),
    )
    kept = [h for h in result.hypotheses if h.callsite_id == callsite.stable_callsite_id]
    # The lead is NOT discarded just because the bounded analysis saw no flow.
    assert len(kept) == 1
    hypothesis = kept[0]
    assert hypothesis.taint_status == "no_path"
    assert hypothesis.taint_path == ()
    assert hypothesis.taint_reason == ""
    # Reachability is an independent fact and stays reachable.
    assert hypothesis.reachability_status == "reachable"
    assert hypothesis.target_sink == "memcpy"


async def test_n2_parameter_flow_yields_path_found(tmp_path: Path) -> None:
    """N2 失败判据：改形参后仍 no_path 即失败。"""
    index = await _index(tmp_path, _PARAM_FLOW, name="n2")
    summary = index.taint
    assert summary is not None
    callsite = _memcpy_callsite(index, function_contains="sink_only")

    assert summary.status == "path_found"
    assert summary.paths_by_callsite[callsite.stable_callsite_id] == "path_found"
    assert callsite.stable_callsite_id in {
        path.sink.callsite_id for path in summary.paths
    }

    result = build_pre_execution_hypothesis_set(
        index, run_id="n2", reachability=_reachable_memcpy(),
    )
    hypothesis = next(
        h for h in result.hypotheses
        if h.callsite_id == callsite.stable_callsite_id
    )
    assert hypothesis.taint_status == "path_found"
    assert hypothesis.taint_path
    assert hypothesis.source_kind
    assert hypothesis.sink_tier == "write"


def test_n3_taint_status_never_filters_leads() -> None:
    """N3: ``taint_status`` may annotate, never continue/break/filter/discard."""
    assert _TAINT_STATUS_FILTER_EXEMPT == {}

    source_path = Path(taint_module.__file__)
    tree = ast.parse(source_path.read_text(encoding="utf-8"))

    occurrences: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id == "taint_status":
            occurrences.append((node.lineno, "name"))
        if isinstance(node, ast.Attribute) and node.attr == "taint_status":
            occurrences.append((node.lineno, "attribute"))
        if isinstance(node, ast.Constant) and node.value == "taint_status":
            occurrences.append((node.lineno, "literal"))
    # No taint_status reference at all -> it cannot gate continue/break/filter.
    assert occurrences == []
    # And no exemption hides one behind a different spelling.
    assert _TAINT_STATUS_FILTER_EXEMPT == {}


async def test_n4_total_path_budget_is_budget_exhausted_not_no_path(
    tmp_path: Path,
) -> None:
    index = await _index(
        tmp_path, _TWO_SINKS, name="n4",
        taint_caps=TaintCaps(max_total_paths=1),
    )
    summary = index.taint
    assert summary is not None
    assert summary.status == "budget_exhausted"
    assert summary.reason == "taint_budget_exhausted:max_total_paths"
    assert summary.truncated is True

    callsite = _memcpy_callsite(index, function_contains="sink_a")
    assert summary.paths_by_callsite[callsite.stable_callsite_id] == (
        "budget_exhausted"
    )
    assert summary.paths_by_callsite[callsite.stable_callsite_id] != "no_path"

    result = build_pre_execution_hypothesis_set(
        index, run_id="n4", reachability=_reachable_memcpy(),
    )
    hypothesis = next(
        h for h in result.hypotheses
        if h.callsite_id == callsite.stable_callsite_id
    )
    assert hypothesis.taint_status == "budget_exhausted"
    assert hypothesis.taint_reason.startswith("taint_budget_exhausted:")
    assert hypothesis.taint_reason == summary.reason
    assert hypothesis.taint_path == ()
