"""AUD-15 A13 + D4 + D5: pure acceptance tests, no ``src/`` changes.

A13  —— 50 函数工程：``perf_counter`` 实测整条索引路径（解析 + 索引 + 污点），
        断言 < 5s（spec §5 A13）且结果非 ``budget_exhausted``。
D4   —— 无入口点：``status="unknown"``、``reason="no_entry_points"``、
        ``paths==()``，且 ``paths_by_callsite`` 为空 —— 不能与 ``no_path`` 混读。
D5   —— 不在可达集：taint 不给该 callsite 写 ``no_path``，假设层为
        ``unknown``；taint 词表与公开结论词表不相交，不能产出 CONFIRMED。
"""

from __future__ import annotations

from dataclasses import fields, replace
from pathlib import Path
from time import perf_counter

from vulnagent.research.hypothesis import Hypothesis, TAINT_STATUSES
from vulnagent.research.hypothesis_generator import build_pre_execution_hypothesis_set
from vulnagent.research.program_index import index_from_ingest_and_map
from vulnagent.research.program_model import ProgramModelProvider

_MEMCPY_ONLY = """\
#include <string.h>
#include <stdint.h>
void write_out(uint8_t *dst, const uint8_t *src) {
  memcpy(dst, src, 8);
}
"""

_REACHABLE_AND_DEAD = """\
#include <string.h>
#include <stdint.h>
void live(uint8_t *dst) {
  dst[0] = 0u;
}
void dead(uint8_t *dst, const uint8_t *src) {
  memcpy(dst, src, 8);
}
void entry(uint8_t *out) {
  live(out);
}
"""

#: A13 threshold. The spec's acceptance upper bound is 5s; local measurement is
#: ~0.07s, so 1.0s keeps a meaningful ~15x headroom instead of a meaningless 70x.
_A13_SECONDS = 1.0


async def _build(
    tmp_path: Path,
    source: str,
    *,
    name: str,
    entry: str | None = "entry",
):
    root = tmp_path / name / "src"
    root.mkdir(parents=True)
    (root / "lib.c").write_text(source, encoding="utf-8")
    pm = await ProgramModelProvider(token_budget=4000).build(root)
    if entry is not None:
        symbol = pm.symbol(entry)
        assert symbol is not None
        pm = replace(pm, entry_points=({"name": symbol.qualified_name},))
    return pm, index_from_ingest_and_map(None, pm)


def _callsite(index, *, callee: str, function_contains: str):
    matches = [
        ref for ref in index.call_sites
        if ref.callee_name.casefold() == callee
        and function_contains in (ref.enclosing_function or "")
    ]
    assert len(matches) == 1
    return matches[0]


def _fifty_function_source() -> str:
    """Exactly 50 functions: 48 leaves + ``chain`` + ``entry`` (one memcpy)."""

    leaves = "\n".join(
        f"void f{i}(uint8_t *d) {{ d[0] = 0u; }}" for i in range(48)
    )
    calls = "\n".join(f"  f{i}(out);" for i in range(48))
    return f"""\
#include <string.h>
#include <stdint.h>
{leaves}
void chain(uint8_t *d, const uint8_t *s) {{
  memcpy(d, s, 8);
}}
void entry(uint8_t *out, const uint8_t *in) {{
{calls}
  chain(out, in);
}}
"""


class TestA13FiftyFunctionBudget:
    async def test_fifty_functions_complete_within_five_seconds(
        self, tmp_path: Path,
    ) -> None:
        root = tmp_path / "scale" / "src"
        root.mkdir(parents=True)
        (root / "lib.c").write_text(_fifty_function_source(), encoding="utf-8")

        started = perf_counter()
        pm = await ProgramModelProvider(token_budget=4000).build(root)
        symbol = pm.symbol("entry")
        assert symbol is not None
        pm = replace(pm, entry_points=({"name": symbol.qualified_name},))
        index = index_from_ingest_and_map(None, pm)
        elapsed = perf_counter() - started
        # Measurement evidence for the acceptance record (run with -s).
        print(f"A13 elapsed={elapsed:.3f}s functions={index.taint.counters['functions_analyzed']}")

        summary = index.taint
        assert summary is not None
        assert len(index.function_ranges) == 50
        assert summary.counters["functions_analyzed"] == 50
        assert summary.status == "path_found"
        assert summary.status != "budget_exhausted"
        assert summary.reason == ""
        assert summary.truncated is False
        assert elapsed < _A13_SECONDS


class TestD4NoEntryPoints:
    async def test_no_entry_points_is_unknown_and_never_no_path(
        self, tmp_path: Path,
    ) -> None:
        pm, index = await _build(
            tmp_path, _MEMCPY_ONLY, name="d4", entry=None,
        )
        assert pm.entry_points == ()
        summary = index.taint
        assert summary is not None

        assert summary.status == "unknown"
        assert summary.status != "no_path"
        assert summary.reason == "no_entry_points"
        assert summary.paths == ()
        # No callsite may be stamped ``no_path`` when there was no entry at all.
        assert summary.paths_by_callsite == {}
        assert "no_path" not in summary.paths_by_callsite.values()

        result = build_pre_execution_hypothesis_set(
            index, run_id="d4", reachability=index.reachability,
        )
        callsite = _callsite(index, callee="memcpy", function_contains="write_out")
        hypothesis = next(
            h for h in result.hypotheses
            if h.callsite_id == callsite.stable_callsite_id
        )
        assert hypothesis.taint_status == "unknown"
        assert hypothesis.taint_status != "no_path"
        assert hypothesis.taint_status != "path_found"
        assert hypothesis.taint_path == ()


class TestD5NotReachableIsUnknown:
    async def test_unreachable_callsite_is_unknown_and_cannot_confirm(
        self, tmp_path: Path,
    ) -> None:
        _pm, index = await _build(tmp_path, _REACHABLE_AND_DEAD, name="d5")
        summary = index.taint
        assert summary is not None

        # The whole (reachable) analysis really concluded ``no_path`` -- the
        # dead callsite must still not inherit that label.
        assert summary.status == "no_path"
        dead = _callsite(index, callee="memcpy", function_contains="dead")
        assert dead.stable_callsite_id not in summary.paths_by_callsite
        assert "no_path" not in summary.paths_by_callsite.values()

        reachability = index.reachability
        assert reachability is not None
        assert reachability.status == "classified"
        assert "memcpy" in reachability.unknown_sinks
        assert "memcpy" not in reachability.reachable_sinks

        result = build_pre_execution_hypothesis_set(
            index, run_id="d5", reachability=reachability,
        )
        hypothesis = next(
            h for h in result.hypotheses
            if h.callsite_id == dead.stable_callsite_id
        )
        assert hypothesis.reachability_status == "unknown"
        assert hypothesis.reachability_status != "reachable"
        assert hypothesis.taint_status == "unknown"
        assert hypothesis.taint_status != "no_path"
        assert hypothesis.taint_status != "path_found"
        assert hypothesis.taint_path == ()
        # The taint layer cannot express a public verdict: it still cannot
        # upgrade anything to CONFIRMED (the confirmation gate stays in
        # ``verification/`` and is covered by the T10 architecture guard).
        assert TAINT_STATUSES.isdisjoint({
            "CANDIDATE", "VERIFYING", "CONFIRMED", "REJECTED", "UNCERTAIN",
        })
        assert "confirmed" not in {item.name for item in fields(Hypothesis)}
