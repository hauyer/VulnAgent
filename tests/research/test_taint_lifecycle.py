"""AUD-15 A8: same-function ``free(p)`` then ``p->f``/``*p`` use (annotation).

A lone ``free`` is never a path (it only ends a lifetime). A dereference of the
freed, already-tainted pointer in the SAME function produces exactly one
``write``-tier path whose subtype is ``use_after_free`` (CWE-416). The path is
anchored on the real ``free`` callsite id, so the hypothesis projection keeps
``taint_status="path_found"`` while candidacy (which sites are kept) stays
unchanged. Cross-function UAF is deliberately NOT modelled.

Fail-closed: a budget hit still reports ``taint_budget_exhausted:<counter>``
and never degrades to ``no_path``.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from vulnagent.research.hypothesis_generator import build_pre_execution_hypothesis_set
from vulnagent.research.program_index import index_from_ingest_and_map
from vulnagent.research.program_model import ProgramModelProvider
from vulnagent.research.reachability import ReachabilitySummary
from vulnagent.research.sink_catalog import (
    DANGEROUS_SINKS,
    SINK_BY_NAME,
    USE_AFTER_FREE,
)
from vulnagent.research.taint import TaintCaps, TaintSummary

# ---------------------------------------------------------------------------
# A8 positive fixture (line numbers are asserted verbatim).
# ---------------------------------------------------------------------------

_LIFECYCLE = """\
#include <stdlib.h>
#include <stdint.h>
typedef struct { int len; uint8_t buf[16]; } ctx_t;
void consume(ctx_t *p, int x) {
  free(p);
  p->len = x;
}
void entry(ctx_t *p, int x) {
  consume(p, x);
}
"""

_FREE_LINE = 5
_USE_LINE = 6
_ENTRY_CALL_LINE = 9

# ---------------------------------------------------------------------------
# A8 negative fixture: a lone ``free`` must not become a path.
# ---------------------------------------------------------------------------

_LONE_FREE = """\
#include <stdlib.h>
typedef struct { int len; } ctx_t;
void release_only(ctx_t *p) {
  free(p);
}
void entry(ctx_t *p) {
  release_only(p);
}
"""

_LONE_FREE_LINE = 4

# ---------------------------------------------------------------------------
# Budget fixture: two UAF uses from the SAME source exhaust the per-source cap.
# ---------------------------------------------------------------------------

_BUDGET_UAF = """\
#include <stdlib.h>
#include <stdint.h>
typedef struct { int len; uint8_t buf[16]; } ctx_t;
void consume(ctx_t *p, int x) {
  free(p);
  p->len = x;
  free(p);
  p->len = x;
}
void entry(ctx_t *p, int x) {
  consume(p, x);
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


def _reachable_free() -> ReachabilitySummary:
    return ReachabilitySummary(
        status="classified",
        reachable_sinks=("free",),
        sink_count=1,
    )


def _free_callsites(index) -> list:
    matches = [
        ref for ref in index.call_sites if ref.callee_name.casefold() == "free"
    ]
    return sorted(matches, key=lambda ref: ref.line or 0)


def _hypotheses(index, *, taint=None):
    return build_pre_execution_hypothesis_set(
        index, run_id="a8", reachability=_reachable_free(), taint=taint,
    )


class TestUseAfterFree:
    async def test_free_then_field_write_is_one_write_tier_uaf_path(
        self, tmp_path: Path,
    ) -> None:
        index = await _index(tmp_path, _LIFECYCLE, name="uaf")
        summary = index.taint
        assert summary is not None

        uaf_paths = [
            path for path in summary.paths
            if path.sink.subtype == USE_AFTER_FREE
        ]
        assert len(uaf_paths) == 1
        path = uaf_paths[0]
        assert path.sink.tier == "write"
        assert path.sink.cwe == "CWE-416"
        # The lifetime boundary is the real catalog call, so the path joins the
        # free callsite (and not a synthetic store id).
        free_ref = _free_callsites(index)[0]
        assert path.sink.callsite_id == free_ref.stable_callsite_id
        assert path.sink.sink_name == "free"
        assert path.sink.file == "lib.c"
        assert path.sink.line == _FREE_LINE
        assert path.sink.function.endswith("consume")
        assert path.sink.driven_by == "use_after_free"
        assert path.sink.field == "p->len"
        assert [(step.kind, step.function, step.line) for step in path.steps] == [
            ("call_arg", "lib.entry", _ENTRY_CALL_LINE),
            ("field_write", "lib.consume", _USE_LINE),
        ]
        assert path.path_len == 2
        assert path.control_status == "unknown"

        assert summary.status == "path_found"
        assert summary.paths_by_callsite[free_ref.stable_callsite_id] == "path_found"

    async def test_hypothesis_gets_the_subtype_but_candidacy_is_unchanged(
        self, tmp_path: Path,
    ) -> None:
        index = await _index(tmp_path, _LIFECYCLE, name="uaf-hypothesis")
        free_ref = _free_callsites(index)[0]

        annotated = _hypotheses(index)
        hypothesis = next(
            h for h in annotated.hypotheses
            if h.callsite_id == free_ref.stable_callsite_id
        )
        # The lead is annotated, never upgraded into a verdict.
        assert hypothesis.taint_status == "path_found"
        assert hypothesis.sink_subtype == USE_AFTER_FREE
        assert hypothesis.sink_tier == "write"
        assert hypothesis.taint_path
        assert all("@" in item for item in hypothesis.taint_path)
        ref = next(
            r for r in annotated.evidence_refs
            if r["callsite_id"] == free_ref.stable_callsite_id
        )
        assert ref["taint"]["taint_status"] == "path_found"
        assert ref["taint"]["sink_subtype"] == USE_AFTER_FREE
        assert ref["taint"]["sink_tier"] == "write"

        # With an empty annotation the SAME callsites are kept: taint never
        # filters, ranks away or drops a lead.
        blank = TaintSummary(status="unknown", taint_digest="", index_digest="")
        plain = _hypotheses(index, taint=blank)
        assert [
            (h.hypothesis_id, h.callsite_id, h.cwe, h.target_sink, h.reach_chain)
            for h in plain.hypotheses
        ] == [
            (h.hypothesis_id, h.callsite_id, h.cwe, h.target_sink, h.reach_chain)
            for h in annotated.hypotheses
        ]

    def test_subtype_is_not_a_second_dangerous_name_list(self) -> None:
        # ``use_after_free`` is a lifetime shape under the existing write tier;
        # no function ever becomes this sink by name.
        assert USE_AFTER_FREE not in SINK_BY_NAME
        assert USE_AFTER_FREE not in {sink.name for sink in DANGEROUS_SINKS}
        assert USE_AFTER_FREE not in {sink.subtype for sink in DANGEROUS_SINKS}
        assert SINK_BY_NAME["free"].subtype == "free_operation"
        assert SINK_BY_NAME["free"].tier == "write"


class TestLoneFreeIsNoPath:
    async def test_free_without_a_later_use_emits_no_path(
        self, tmp_path: Path,
    ) -> None:
        index = await _index(tmp_path, _LONE_FREE, name="lone-free")
        summary = index.taint
        assert summary is not None

        assert summary.paths == ()
        assert summary.status == "no_path"
        free_ref = _free_callsites(index)[0]
        assert free_ref.line == _LONE_FREE_LINE
        assert summary.paths_by_callsite[free_ref.stable_callsite_id] == "no_path"
        # A free_operation lead is no longer emitted on its own.
        assert not [
            path for path in summary.paths
            if path.sink.subtype == "free_operation"
        ]


class TestUafBudgetStillFailsClosed:
    async def test_second_uaf_hits_the_counter_and_never_degrades_to_no_path(
        self, tmp_path: Path,
    ) -> None:
        index = await _index(
            tmp_path, _BUDGET_UAF, name="uaf-budget",
            taint_caps=TaintCaps(max_paths_per_source=1),
        )
        summary = index.taint
        assert summary is not None

        assert summary.status == "budget_exhausted"
        assert summary.reason == "taint_budget_exhausted:max_paths_per_source"
        assert summary.truncated is True
        # The second UAF use is what trips the per-source counter; partial
        # results are discarded but MUST NOT read as "no flow".
        assert summary.paths == ()
        free_ids = [
            ref.stable_callsite_id for ref in _free_callsites(index)
        ]
        assert len(free_ids) == 2
        for callsite_id in free_ids:
            assert summary.paths_by_callsite[callsite_id] == "budget_exhausted"
            assert summary.paths_by_callsite[callsite_id] != "no_path"
