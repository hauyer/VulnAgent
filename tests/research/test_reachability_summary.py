"""T3/T4: one reachability BFS and the frozen reachability summary.

Hard point C (scope is a constant), hard point F (delegated BFS keeps the
pre-change behaviour) and Q3 (cache reuse is digest-gated) are asserted here.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace

import pytest

from vulnagent.research.coverage_profile import _reachable_from_entries
from vulnagent.research.program_index import (
    ProgramIndex,
    build_program_index,
    ensure_reachability,
    index_digest,
    index_from_ingest_and_map,
)
from vulnagent.research.program_model import ProgramMap, RepoSnapshot
from vulnagent.research.reachability import (
    SCOPE_FUNCTION_LEVEL_STATIC_ONLY,
    ReachabilitySummary,
    classify_reachable,
    reachable_function_names,
    summarize_reachability,
)
from vulnagent.research.target_ref import TargetRef


class _CountingCallGraph(dict):
    """dict subclass that counts ``get`` calls (the BFS edge lookup)."""

    get_calls = 0

    def get(self, key, default=None):  # type: ignore[override]
        self.get_calls += 1
        return super().get(key, default)


def _pm(
    call_graph: dict[str, tuple[str, ...]],
    entry_points: list[dict],
    *,
    snapshot_id: str = "snap",
) -> ProgramMap:
    return ProgramMap(
        snapshot=RepoSnapshot(
            snapshot_id=snapshot_id, project_identity="t", commit="",
            target_dir=".",
        ),
        call_graph=call_graph,
        entry_points=tuple(entry_points),
    )


def _ref(callsite_id: str, *, path: tuple[str, ...] = ()) -> TargetRef:
    return TargetRef(
        source_location="a.c:10",
        stable_callsite_id=callsite_id,
        enclosing_function="f",
        callee_name="memcpy",
        file="a.c",
        line=10,
        column=1,
        file_hash="h",
        source_snapshot_id="snap",
        entry_to_callsite_path=path,
    )


class TestOneTraversal:
    """T3: exactly one pass over the call graph, never a second BFS."""

    def test_reachable_function_names_visits_each_node_once(self) -> None:
        graph = _CountingCallGraph(
            {"entry": ("a", "b"), "a": ("c",), "b": ("c",), "c": ()}
        )
        names = reachable_function_names(_pm(graph, [{"name": "entry"}]))
        assert names == {"entry", "a", "b", "c"}
        assert graph.get_calls == 4

    def test_legacy_shell_shares_the_single_traversal(self) -> None:
        graph = _CountingCallGraph({"entry": ("a",), "a": ("sink",), "sink": ()})
        pm = _pm(graph, [{"name": "entry"}])
        reachable_function_names(pm)
        assert _reachable_from_entries(pm) == {"entry", "a", "sink"}
        # Two separate calls traverse twice; a single summary/traversal must not.
        assert graph.get_calls == 6

    def test_summary_does_not_run_a_second_bfs(self) -> None:
        graph = _CountingCallGraph(
            {"entry": ("a", "b"), "a": ("c",), "b": ("c",), "c": ()}
        )
        summary = summarize_reachability(_pm(graph, [{"name": "entry"}]), {"c"})
        assert summary.reachable_sinks == ("c",)
        # entry, a and b are expanded once; c is a sink, so its edge tuple is
        # not read. A second BFS would roughly double the count.
        assert graph.get_calls == 3


class TestReachabilitySummary:
    def test_normal_graph_fields(self) -> None:
        pm = _pm(
            {"entry": ("sink_a",), "sink_a": ()},
            [{"name": "entry"}],
        )
        summary = summarize_reachability(
            pm,
            {"sink_a", "ghost"},
            unattributed_callsites=3,
            index_digest="digest-1",
        )
        assert summary.status == "classified"
        assert summary.reachable_sinks == ("sink_a",)
        assert summary.unknown_sinks == ("ghost",)
        assert summary.truncated is False
        assert summary.reason == ""
        assert summary.entry_count == 1
        assert summary.sink_count == 2
        assert summary.unattributed_callsites == 3
        assert summary.index_digest == "digest-1"

    def test_no_entry_is_unknown_and_all_sinks_unknown(self) -> None:
        summary = summarize_reachability(
            _pm({"main": ("a",)}, []), {"sink_a", "sink_b"},
        )
        assert summary.status == "unknown"
        assert summary.reachable_sinks == ()
        assert summary.unknown_sinks == ("sink_a", "sink_b")
        assert summary.entry_count == 0
        assert "no entry" in summary.reason

    def test_covered_none_makes_no_uncalled_claim(self) -> None:
        pm = _pm({"entry": ("sink_a",), "sink_a": ()}, [{"name": "entry"}])
        classified = classify_reachable(pm, {"sink_a"}, covered=None)
        assert classified["reachable_uncalled"] == []
        summary = summarize_reachability(pm, {"sink_a"})
        assert not hasattr(summary, "reachable_uncalled")
        assert summary.reachable_sinks == ("sink_a",)

    def test_scope_is_fixed_vocabulary(self) -> None:
        summary = summarize_reachability(
            _pm({}, []), {"sink_a"},
        )
        assert summary.scope == SCOPE_FUNCTION_LEVEL_STATIC_ONLY
        with pytest.raises(ValueError):
            ReachabilitySummary(status="unknown", scope="callsite_level_dynamic")

    def test_truncated_is_preserved(self) -> None:
        graph: dict[str, tuple[str, ...]] = {
            "entry": tuple(f"f{i}" for i in range(40)),
        }
        for i in range(40):
            graph[f"f{i}"] = ("sink",)
        summary = summarize_reachability(_pm(graph, [{"name": "entry"}]), {"sink"})
        assert summary.truncated is True
        assert summary.reachable_sinks == ("sink",)


class TestIndexDigest:
    def test_digest_is_order_independent_and_recomputable(self) -> None:
        refs = [_ref("cs-aaa"), _ref("cs-bbb")]
        forward = build_program_index(
            source_snapshot_id="snap", call_sites=refs, parser="tree_sitter",
        )
        backward = build_program_index(
            source_snapshot_id="snap", call_sites=list(reversed(refs)),
            parser="tree_sitter",
        )
        assert index_digest(forward) == index_digest(backward)

        # Independent recomputation of the documented canonical payload.
        payload = {
            "source_snapshot_id": "snap",
            "parser": "tree_sitter",
            "callsite_ids": ["cs-aaa", "cs-bbb"],
        }
        canonical = json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        )
        expected = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        assert index_digest(forward) == expected

    def test_identity_change_changes_digest(self) -> None:
        base = build_program_index(
            source_snapshot_id="snap", call_sites=[_ref("cs-aaa")],
            parser="tree_sitter",
        )
        other = build_program_index(
            source_snapshot_id="snap-2", call_sites=[_ref("cs-aaa")],
            parser="tree_sitter",
        )
        assert index_digest(base) != index_digest(other)


class TestIndexTimeSummary:
    def _index(self) -> ProgramIndex:
        fact = {
            "callee": "strcpy",
            "file": "parse.c",
            "line": 42,
            "column": 5,
            "qualified_function": "entry",
            "function": "entry",
            "arguments": ["dst", "src"],
            "file_hash": "hh",
        }
        pm = ProgramMap(
            snapshot=RepoSnapshot(
                snapshot_id="snap-map", project_identity="t", commit="",
                target_dir=".",
            ),
            call_graph={"entry": ("strcpy",)},
            entry_points=({"name": "entry"},),
            call_facts=(fact,),
        )
        return index_from_ingest_and_map(None, pm)

    def test_index_freezes_reachability_on_its_own_digest(self) -> None:
        index = self._index()
        summary = index.reachability
        assert summary is not None
        assert summary.index_digest == index_digest(index)
        assert summary.status == "classified"
        assert summary.reachable_sinks == ("strcpy",)
        assert summary.entry_count == 1
        # Two unresolved sites: the located AST fact has no entry->callsite path,
        # and the function-level call-graph edge is a separate unresolved site.
        assert summary.unattributed_callsites == 2

    def test_ensure_reachability_reuses_matching_digest(self) -> None:
        index = self._index()
        assert ensure_reachability(index) is index

    def test_ensure_reachability_recomputes_on_digest_mismatch(self) -> None:
        index = self._index()
        stale = replace(
            index,
            reachability=ReachabilitySummary(
                status="classified",
                reachable_sinks=("bogus",),
                index_digest="0" * 64,
            ),
        )
        pm = ProgramMap(
            snapshot=RepoSnapshot(
                snapshot_id="snap-map", project_identity="t", commit="",
                target_dir=".",
            ),
            call_graph={"entry": ("strcpy",)},
            entry_points=({"name": "entry"},),
        )
        fixed = ensure_reachability(stale, program_map=pm)
        assert fixed.reachability is not None
        assert fixed.reachability.index_digest == index_digest(fixed)
        assert fixed.reachability.reachable_sinks == ("strcpy",)
        assert fixed.reachability.reachable_sinks != ("bogus",)

    def test_ensure_reachability_without_map_stays_unknown(self) -> None:
        index = self._index()
        stale = replace(
            index,
            reachability=ReachabilitySummary(
                status="classified",
                reachable_sinks=("bogus",),
                index_digest="0" * 64,
            ),
        )
        fixed = ensure_reachability(stale)
        assert fixed.reachability is not None
        assert fixed.reachability.index_digest == index_digest(fixed)
        assert fixed.reachability.status == "unknown"
        assert fixed.reachability.reachable_sinks == ()
        assert "program map unavailable" in fixed.reachability.reason
