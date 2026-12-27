"""AUD-29: summary projection and the ``max_path_len`` degradation.

The fixture is a straight 40-deep call chain, one hop longer than the default
32-step cap on purpose. Pre-AUD-29 the whole projection returned
``budget_exhausted:max_path_len`` with zero paths; the default producer must
now degrade the deep callee to a ``summary_only`` witness instead of closing
everything. The legacy producer must keep the old hard failure, and every
budget counter must still fail closed (``paths == ()``).
"""

from __future__ import annotations

from collections import Counter
from dataclasses import replace
from pathlib import Path

import pytest

from vulnagent.research.program_index import index_from_ingest_and_map
from vulnagent.research.program_model import ProgramModelProvider
from vulnagent.research.taint import (
    REASON_BUDGET_PREFIX,
    TaintCaps,
    build_taint_summary,
)

_CHAIN = 40


def _project(sink_calls: int = 2) -> str:
    lines = ["#include <string.h>", "#include <stdint.h>"]
    body = "".join(
        "  memcpy(dst, src, %s);\n" % ("n" if step == 0 else "1")
        for step in range(sink_calls)
    )
    lines.append(
        "void f%d(uint8_t *dst, const uint8_t *src, size_t n) {\n%s}"
        % (_CHAIN - 1, body)
    )
    for index in range(_CHAIN - 2, -1, -1):
        lines.append(
            "void f%d(uint8_t *dst, const uint8_t *src, size_t n) {\n"
            "  f%d(dst, src, n);\n"
            "}" % (index, index + 1)
        )
    lines.append(
        "void entry(uint8_t *dst, const uint8_t *src, size_t n) {\n"
        "  f0(dst, src, n);\n"
        "}"
    )
    return "\n".join(lines) + "\n"


async def _index_for(tmp_path: Path, sink_calls: int = 2):
    (tmp_path / "lib.c").write_text(_project(sink_calls), encoding="utf-8")
    pm = await ProgramModelProvider(token_budget=8000).build(tmp_path)
    entry = pm.symbol("entry")
    assert entry is not None
    pm = replace(pm, entry_points=({"name": entry.qualified_name},))
    index = index_from_ingest_and_map(None, pm)
    return pm, replace(index, source_facts=pm.call_facts)


class TestDepthWallDegrades:
    async def test_default_producer_keeps_evidence_at_the_depth_wall(
        self, tmp_path: Path,
    ) -> None:
        pm, index = await _index_for(tmp_path)
        summary = build_taint_summary(index, program_map=pm)

        assert summary.status == "path_found"
        assert summary.reason == ""
        assert summary.truncated is True
        assert summary.paths
        assert {path.witness_kind for path in summary.paths} == {"summary_only"}
        assert summary.counters["summary_hops"] >= 1
        # A depth wall must never be reported as a closed budget anymore.
        assert "max_path_len" not in summary.reason

    async def test_legacy_producer_keeps_the_hard_failure(
        self, tmp_path: Path,
    ) -> None:
        pm, index = await _index_for(tmp_path)
        summary = build_taint_summary(
            index, program_map=pm, caps=TaintCaps(max_path_len=1),
            projection="legacy",
        )

        assert summary.status == "budget_exhausted"
        assert summary.reason == f"{REASON_BUDGET_PREFIX}max_path_len"
        assert summary.truncated is True
        assert summary.paths == ()

    async def test_summary_projection_is_explicit_and_bounded(
        self, tmp_path: Path,
    ) -> None:
        pm, index = await _index_for(tmp_path)
        summary = build_taint_summary(
            index, program_map=pm, projection="summary",
        )

        assert summary.status == "path_found"
        assert summary.paths
        assert {path.witness_kind for path in summary.paths} == {"summary_only"}
        assert summary.counters["summary_paths"] == len(summary.paths)

    async def test_summary_projection_still_fails_closed_on_caps(
        self, tmp_path: Path,
    ) -> None:
        pm, index = await _index_for(tmp_path)
        summary = build_taint_summary(
            index, program_map=pm, caps=TaintCaps(max_paths_per_source=1),
            projection="summary",
        )

        assert summary.status == "budget_exhausted"
        assert summary.reason == f"{REASON_BUDGET_PREFIX}max_paths_per_source"
        assert summary.paths == ()

    async def test_legacy_paths_are_marked_as_step_witnesses(
        self, tmp_path: Path,
    ) -> None:
        pm, index = await _index_for(tmp_path)
        summary = build_taint_summary(
            index, program_map=pm, caps=TaintCaps(max_path_len=1 << 30),
            projection="legacy",
        )

        assert summary.status == "path_found"
        assert {path.witness_kind for path in summary.paths} == {"steps"}


class TestHopIsBounded:
    """A summary hop must not charge the global per-source cap to death."""

    async def test_large_summary_cannot_close_the_projection(
        self, tmp_path: Path,
    ) -> None:
        pm, index = await _index_for(tmp_path, sink_calls=1030)
        summary = build_taint_summary(index, program_map=pm)

        assert summary.status == "path_found"
        assert summary.reason == ""
        assert summary.paths
        # The bound is per source parameter, not global: the entry's tainted
        # ``dst`` and ``src`` parameters each contribute at most one hop budget.
        per_source = Counter(path.source.name for path in summary.paths)
        assert set(per_source) == {"dst", "src"}
        assert max(per_source.values()) <= 1024
        assert summary.counters["summary_hops"] >= 1


_DIAMOND_LAYERS = 11


def _diamond(sink_calls: int = 2) -> str:
    """A layered DAG: 2^(layers+1) routes arrive at the same sink site.

    The forward tracer charges every route, the summary producer charges only
    distinct ``(source, sink)`` pairs -- exactly the structural gap AUD-29
    exists to close.
    """

    lines = ["#include <string.h>"]
    body = "".join("  memcpy(d, d, 1);\n" for _ in range(sink_calls))
    lines.append("void sink_site(uint8_t *d) {\n%s}" % body)
    for level in range(_DIAMOND_LAYERS, -1, -1):
        calls = (
            "  sink_site(d);\n" if level == _DIAMOND_LAYERS
            else "  a%d(d); b%d(d);\n" % (level + 1, level + 1)
        )
        lines.append("void a%d(uint8_t *d) {\n%s}" % (level, calls))
        lines.append("void b%d(uint8_t *d) {\n%s}" % (level, calls))
    lines.append("void entry(uint8_t *d) {\n  a0(d); b0(d);\n}")
    return "\n".join(lines) + "\n"


async def _diamond_index(tmp_path: Path, sink_calls: int = 2):
    (tmp_path / "diamond.c").write_text(_diamond(sink_calls), encoding="utf-8")
    pm = await ProgramModelProvider(token_budget=8000).build(tmp_path)
    entry = pm.symbol("entry")
    assert entry is not None
    pm = replace(pm, entry_points=({"name": entry.qualified_name},))
    index = index_from_ingest_and_map(None, pm)
    return pm, replace(index, source_facts=pm.call_facts)


class TestTracerBudgetFallback:
    """``auto`` must not close everything when the enumeration blows a cap."""

    async def test_tracer_cap_falls_back_to_the_summary_producer(
        self, tmp_path: Path,
    ) -> None:
        pm, index = await _diamond_index(tmp_path)
        summary = build_taint_summary(
            index, program_map=pm, caps=TaintCaps(max_paths_per_source=64),
        )

        assert summary.status == "path_found"
        assert summary.reason == ""
        assert summary.truncated is True
        assert summary.paths
        assert {path.witness_kind for path in summary.paths} == {"summary_only"}
        assert summary.counters["tracer_budget_fallback"] == 1
        assert summary.counters["tracer_budget_max_paths_per_source"] == 1
        # The failed tracer's real counter is preserved for diagnosability.
        assert summary.counters["paths_visited"] > 64

    async def test_fallback_still_fails_closed_on_its_own_cap(
        self, tmp_path: Path,
    ) -> None:
        pm, index = await _diamond_index(tmp_path)
        summary = build_taint_summary(
            index, program_map=pm, caps=TaintCaps(max_paths_per_source=1),
        )

        assert summary.status == "budget_exhausted"
        assert summary.reason == f"{REASON_BUDGET_PREFIX}max_paths_per_source"
        assert summary.paths == ()

    async def test_empty_substitute_keeps_the_cap_failure(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        # A substitute that proves nothing must not turn the real cap hit into
        # an invented ``unknown`` reason.
        from vulnagent.research import taint as taint_module

        pm, index = await _diamond_index(tmp_path)
        monkeypatch.setattr(
            taint_module, "_summary_projection",
            lambda **kwargs: ([], {}, {}),
        )
        summary = build_taint_summary(
            index, program_map=pm, caps=TaintCaps(max_paths_per_source=64),
        )

        assert summary.status == "budget_exhausted"
        assert summary.reason == f"{REASON_BUDGET_PREFIX}max_paths_per_source"
        assert summary.paths == ()
        assert summary.counters["paths_visited"] > 64

    async def test_legacy_never_uses_the_fallback(self, tmp_path: Path) -> None:
        pm, index = await _diamond_index(tmp_path)
        summary = build_taint_summary(
            index, program_map=pm, caps=TaintCaps(max_paths_per_source=64),
            projection="legacy",
        )

        assert summary.status == "budget_exhausted"
        assert summary.reason == f"{REASON_BUDGET_PREFIX}max_paths_per_source"
        assert summary.paths == ()


async def test_unknown_projection_is_rejected(tmp_path: Path) -> None:
    pm, index = await _index_for(tmp_path)
    with pytest.raises(ValueError):
        build_taint_summary(index, program_map=pm, projection="bogus")
