"""Site 3.2: the fact graph must be a bounded projection, not an unbounded store.

The graph feeds every agent prompt, so a long campaign used to pay for
observations from twenty revisions ago and to grow without a ceiling.
These tests pin the guarantees: aging demotion, hard node cap with protected
verdict anchors, re-touch revival, and the Settings -> planner step cap.
"""

from __future__ import annotations

import pytest

from vulnagent.agent_runtime.fact_graph import (
    MAX_FACT_NODES,
    STALE_AFTER_REVISIONS,
    FactKind,
    FactNode,
    LayeredFactGraph,
)


def _node(fact_id: str, kind: str = FactKind.OBSERVATION.value, **meta) -> FactNode:
    return FactNode(
        fact_id=fact_id,
        kind=kind,
        title=f"fact {fact_id}",
        summary=f"summary {fact_id}",
        metadata=dict(meta),
    )


def _graph_with(num_obs: int) -> LayeredFactGraph:
    graph = LayeredFactGraph()
    graph.upsert_node(_node("target:1", FactKind.TARGET.value))
    for i in range(num_obs):
        graph.upsert_node(_node(f"obs:{i}"))
    return graph


def _tick(graph: LayeredFactGraph, times: int | None = None) -> None:
    """Advance the revision clock without adding new facts."""
    for _ in range(times if times is not None else STALE_AFTER_REVISIONS + 1):
        graph.upsert_node(_node("tick"))


class TestStaleDemotion:
    def test_aging_observations_become_stale_and_leave_the_prompt(self):
        graph = _graph_with(3)
        _tick(graph)

        assert graph.mark_stale() == 3

        brief = graph.render_compact_brief(max_chars=4000)
        assert "obs:0" not in brief
        # Target is a verdict anchor: never demoted.
        assert "target:1" in brief

    def test_stale_nodes_stay_traceable(self):
        graph = _graph_with(1)
        _tick(graph)
        graph.mark_stale()

        node = graph.get("obs:0")
        assert node is not None
        assert (node.metadata or {}).get("stale") is True
        # Layer 3 still resolves for auditing.
        assert graph.layer3_evidence_ids("obs:0") == ()
        assert any(
            row["fact_id"] == "obs:0"
            for row in graph.layer2_summaries(limit=999, include_stale=True)
        )
        assert not any(
            row["fact_id"] == "obs:0"
            for row in graph.layer2_summaries(limit=999)
        )

    def test_protected_kinds_never_go_stale(self):
        graph = LayeredFactGraph()
        graph.upsert_node(_node("target:1", FactKind.TARGET.value))
        graph.upsert_node(_node("cand:1", FactKind.CANDIDATE.value))
        graph.upsert_node(_node("ver:1", FactKind.VERIFICATION.value))
        _tick(graph)

        assert graph.mark_stale() == 0
        for fid in ("target:1", "cand:1", "ver:1"):
            assert (graph.get(fid).metadata or {}).get("stale") is None

    def test_re_touch_revives_a_stale_node(self):
        graph = _graph_with(1)
        _tick(graph)
        graph.mark_stale()
        assert (graph.get("obs:0").metadata or {}).get("stale") is True

        graph.upsert_node(_node("obs:0"))
        revived = graph.get("obs:0")
        assert (revived.metadata or {}).get("stale") is None
        assert (revived.metadata or {}).get("stale_at_revision") is None
        assert "obs:0" in graph.render_compact_brief(max_chars=4000)

    def test_mark_stale_is_idempotent(self):
        graph = _graph_with(2)
        _tick(graph)
        assert graph.mark_stale() == 2
        assert graph.mark_stale() == 0


class TestNodeCap:
    def test_cap_evicts_least_recently_touched(self, monkeypatch):
        import vulnagent.agent_runtime.fact_graph as fg

        monkeypatch.setattr(fg, "MAX_FACT_NODES", 5)
        graph = LayeredFactGraph()
        graph.upsert_node(_node("target:1", FactKind.TARGET.value))
        for i in range(10):
            graph.upsert_node(_node(f"obs:{i}"))

        assert graph.node_count == 5
        assert graph.evicted_count == 6
        # Oldest observations go first.
        assert graph.get("obs:0") is None
        assert graph.get("obs:5") is None
        assert graph.get("obs:6") is not None
        assert graph.get("obs:9") is not None
        # Protected anchor survives eviction.
        assert graph.get("target:1") is not None

    def test_eviction_drops_dangling_edges(self, monkeypatch):
        import vulnagent.agent_runtime.fact_graph as fg

        monkeypatch.setattr(fg, "MAX_FACT_NODES", 3)
        graph = LayeredFactGraph()
        graph.upsert_node(_node("target:1", FactKind.TARGET.value))
        graph.upsert_node(_node("obs:0"))
        graph.add_edge("target:1", "obs:0", "guides")
        assert graph.edge_count == 1

        graph.upsert_node(_node("obs:1"))
        graph.upsert_node(_node("obs:2"))  # forces eviction of obs:0
        assert graph.get("obs:0") is None
        assert graph.edge_count == 0

    def test_default_cap_is_documented_constant(self):
        assert MAX_FACT_NODES == 2000
        assert STALE_AFTER_REVISIONS == 12

    def test_stats_reports_health(self):
        graph = _graph_with(2)
        stats = graph.stats()
        assert stats["nodes"] == 3
        assert stats["edges"] == 0
        assert stats["evicted"] == 0
        assert stats["stale"] == 0
        assert stats["max_nodes"] == MAX_FACT_NODES

        _tick(graph)
        graph.mark_stale()
        after = graph.stats()
        assert after["stale"] == 2
        assert after["nodes"] == 4  # tick node survives; stale nodes are kept


class TestMaxAgentStepsWiring:
    def test_settings_value_reaches_the_observation_planner(self, monkeypatch):
        import vulnagent.bootstrap as bootstrap
        from vulnagent.settings import Settings

        captured: dict[str, object] = {}
        real_planner = bootstrap.ObservationLoopPlanner

        def _record(**kwargs):
            captured.update(kwargs)
            return real_planner(**kwargs)

        monkeypatch.setattr(bootstrap, "ObservationLoopPlanner", _record)
        bootstrap.build_mock_application(settings=Settings(max_agent_steps=7))

        assert captured.get("max_agent_steps") == 7


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(pytest.main([__file__, "-q"]))