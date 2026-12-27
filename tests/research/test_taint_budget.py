"""AUD-15 T4: every taint cap fails closed with its own counter name.

The fixture is squeezed so each cap is guaranteed to be exceeded; the summary
MUST report ``budget_exhausted`` with ``taint_budget_exhausted:<counter>`` and
must never degrade to an empty ``no_path`` result.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from vulnagent.research import taint
from vulnagent.research.program_index import index_from_ingest_and_map
from vulnagent.research.program_model import ProgramModelProvider
from vulnagent.research.taint import (
    REASON_BUDGET_PREFIX,
    REASON_NATIVE_FACTS_UNAVAILABLE,
    TaintCaps,
    build_taint_summary,
)

_PROJECT = """\
#include <string.h>
#include <stdint.h>
static const uint8_t *g_cur;
static uint8_t g_buf[64];
void copy(uint8_t *dst, const uint8_t *src, size_t n) {
  memcpy(dst, src, n);
  memcpy(dst, src, 1);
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

#: (caps field, value) chosen so that each counter is definitely exceeded.
_CAP_CASES = (
    ("max_functions", 1),
    ("max_steps_per_function", 0),
    ("max_summary_depth", 0),
    ("max_paths_per_source", 1),
    ("max_total_paths", 1),
    ("max_path_len", 1),
    ("max_global_flows", 0),
)


async def _index_for(tmp_path: Path):
    (tmp_path / "lib.c").write_text(_PROJECT, encoding="utf-8")
    pm = await ProgramModelProvider(token_budget=4000).build(tmp_path)
    entry = pm.symbol("entry")
    assert entry is not None
    pm = replace(pm, entry_points=({"name": entry.qualified_name},))
    index = index_from_ingest_and_map(None, pm)
    return pm, replace(index, source_facts=pm.call_facts)


class TestCapsFailClosed:
    @pytest.mark.parametrize("field,value", _CAP_CASES)
    async def test_cap_hit_reports_budget_exhausted_with_its_counter(
        self, tmp_path: Path, field: str, value: int,
    ) -> None:
        pm, index = await _index_for(tmp_path)
        caps = TaintCaps(**{field: value})
        # AUD-29: ``max_path_len`` no longer closes the whole projection in the
        # default producer; it degrades the deep branch to summary witnesses.
        # The hard-failure contract is pinned on the explicit legacy producer.
        summary = build_taint_summary(
            index,
            program_map=pm,
            caps=caps,
            projection="legacy" if field == "max_path_len" else "auto",
        )

        assert summary.status == "budget_exhausted"
        assert summary.reason == f"{REASON_BUDGET_PREFIX}{field}"
        assert summary.truncated is True
        assert summary.caps[field] == value
        # Fail closed: never an empty success, never ``no_path``.
        assert summary.status != "no_path"
        assert summary.reason != ""
        assert "no_path" not in summary.paths_by_callsite.values()
        assert all(
            status == "budget_exhausted"
            for status in summary.paths_by_callsite.values()
        )

    async def test_default_caps_still_find_the_write_path(self, tmp_path: Path) -> None:
        pm, index = await _index_for(tmp_path)
        summary = build_taint_summary(index, program_map=pm, caps=TaintCaps())

        assert summary.status == "path_found"
        assert summary.truncated is False
        assert any(path.sink.tier == "write" for path in summary.paths)


def _wide_project(statements: int = 300) -> str:
    """One function with ``statements`` facts and no taint reaching a sink."""
    body = "\n".join("  g_slot = 0;" for _ in range(statements))
    return (
        "#include <stdint.h>\n"
        "volatile int g_slot;\n"
        "void wide(uint8_t *dst, const uint8_t *src) {\n"
        "  (void)dst;\n"
        "  (void)src;\n"
        f"{body}\n"
        "}\n"
    )


async def _wide_index(tmp_path: Path, statements: int = 300):
    (tmp_path / "lib.c").write_text(_wide_project(statements), encoding="utf-8")
    pm = await ProgramModelProvider(token_budget=4000).build(tmp_path)
    entry = pm.symbol("wide")
    assert entry is not None
    pm = replace(pm, entry_points=({"name": entry.qualified_name},))
    index = index_from_ingest_and_map(None, pm)
    return pm, replace(index, source_facts=pm.call_facts)


class TestStepBudgetCoversRealFunctions:
    """The default step budget must clear a single large real function.

    The tracer counts one step per fact scan, so ``256`` sat below 205 function
    fact counts measured on libarchive (largest 1814) and every production
    trace failed closed before emitting a path. This fixture pins the boundary:
    the old value still fails closed, the raised default clears it.
    """

    async def test_300_fact_function_clears_default_step_budget(
        self, tmp_path: Path,
    ) -> None:
        pm, index = await _wide_index(tmp_path)
        facts = len(taint._facts_by_function(index.source_facts).get(
            pm.symbol("wide").qualified_name, ()
        ))
        assert facts > 256

        old = build_taint_summary(
            index, program_map=pm, caps=TaintCaps(max_steps_per_function=256)
        )
        assert old.status == "budget_exhausted"
        assert old.reason == f"{REASON_BUDGET_PREFIX}max_steps_per_function"

        summary = build_taint_summary(index, program_map=pm, caps=TaintCaps())
        assert summary.status == "no_path"
        assert summary.reason == ""
        assert summary.paths == ()


def _fanout_project(statements: int = 100) -> str:
    """One entry parameter fanning out to ``statements`` indexed stores."""
    body = "\n".join(f"  dst[{i}] = src[{i}];" for i in range(statements))
    return (
        "#include <stdint.h>\n"
        "void fanout(uint8_t *dst, const uint8_t *src) {\n"
        f"{body}\n"
        "}\n"
    )


async def _fanout_index(tmp_path: Path, statements: int = 100):
    (tmp_path / "lib.c").write_text(_fanout_project(statements), encoding="utf-8")
    pm = await ProgramModelProvider(token_budget=4000).build(tmp_path)
    entry = pm.symbol("fanout")
    assert entry is not None
    pm = replace(pm, entry_points=({"name": entry.qualified_name},))
    index = index_from_ingest_and_map(None, pm)
    return pm, replace(index, source_facts=pm.call_facts)


class TestPathBudgetCoversRealFanout:
    """The default per-source budget must clear a real single-source fan-out.

    libarchive 03b4260 measured 262 paths from one RAR5 entry parameter; the
    old default 32 dropped the whole trace (fail closed) so the summary held
    zero paths. This fixture pins the boundary with 100 indexed stores.
    """

    async def test_100_paths_from_one_source_survive_default(
        self, tmp_path: Path,
    ) -> None:
        pm, index = await _fanout_index(tmp_path)

        old = build_taint_summary(
            index, program_map=pm, caps=TaintCaps(max_paths_per_source=32)
        )
        assert old.status == "budget_exhausted"
        assert old.reason == f"{REASON_BUDGET_PREFIX}max_paths_per_source"

        summary = build_taint_summary(index, program_map=pm, caps=TaintCaps())
        assert summary.status == "path_found"
        assert len(summary.paths) >= 100


#: 2026-11-05 unbounded measurement on the real libarchive 03b4260 workspace:
#: ``(measured peak, default)``. The default is the smallest power of two that is
#: >= 2x the peak, taken over the three entry populations.
_CALIBRATION = {
    "max_functions": (1_133, 4096),
    "max_steps_per_function": (1_176_553, 4_194_304),
    "max_summary_depth": (7, 16),
    "max_total_paths": (435_847, 1_048_576),
    "max_path_len": (16, 32),
    "max_global_flows": (67_440, 262_144),
}

#: Excluded from ``_CALIBRATION``: the 17-entry profile set did not finish its
#: unbounded run inside the 120 s external hard timeout (2026-11-05), so this
#: default is a lower-bound derivation, not a measured peak --
#: cap 取已知下界×2，非完整测量，依据为实测 truncated 于 131 072
_LOWER_BOUND_CALIBRATION = {"max_paths_per_source": (131_072, 262_144)}


class TestCalibratedDefaults:
    """Defaults are measured, not guessed: 2x peak rounded up to a power of two."""

    @pytest.mark.parametrize("field", sorted(_CALIBRATION))
    def test_default_is_double_peak_rounded_to_power_of_two(
        self, field: str,
    ) -> None:
        peak, expected = _CALIBRATION[field]
        value = getattr(TaintCaps(), field)

        assert value == expected
        assert value >= 2 * peak
        assert value & (value - 1) == 0  # power of two
        assert value // 2 < 2 * peak  # and the smallest such power of two

    @pytest.mark.parametrize("field", sorted(_LOWER_BOUND_CALIBRATION))
    def test_lower_bound_default_is_double_known_bound(
        self, field: str,
    ) -> None:
        lower_bound, expected = _LOWER_BOUND_CALIBRATION[field]
        value = getattr(TaintCaps(), field)

        assert value == expected
        assert value == 2 * lower_bound  # 2x known lower bound, not a peak
        assert value & (value - 1) == 0  # power of two


class TestUnavailableIsNotBudget:
    async def test_regex_parser_is_unavailable_not_budget(self, tmp_path: Path) -> None:
        pm, index = await _index_for(tmp_path)
        summary = build_taint_summary(
            replace(index, parser="regex-static-v2"), program_map=pm
        )

        assert summary.status == "unavailable"
        assert summary.reason == REASON_NATIVE_FACTS_UNAVAILABLE
        assert summary.paths == ()
        assert summary.paths_by_callsite == {}
