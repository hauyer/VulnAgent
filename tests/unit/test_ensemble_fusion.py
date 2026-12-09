"""Deterministic cross-route fusion (RRF) for multi-pass localization.

The measured problem: one ``deepseek-v4-flash`` pass on the VulnGym
``uncovered20`` slice recovers 4-5 of 20 advisories, but the *union* of two
independent passes recovers 8. Two-pass exploration is only useful if the merge
step is deterministic, auditable, and able to push a pair that both passes found
above pairs only one pass found. These tests pin that behaviour as pure
functions, with no model, filesystem, or benchmark dependency.
"""

from __future__ import annotations

from vulnagent.research.ensemble_fusion import (
    ENSEMBLE_FUSION_SCHEMA,
    RouteCandidate,
    RouteRanking,
    cluster_candidates,
    fuse_rankings,
    fusion_telemetry,
)


def _cand(
    entry_file: str,
    entry_line: int,
    sink_file: str,
    sink_line: int,
    *,
    pass_index: int = 1,
    model: str = "",
    relation_status: str = "",
    guard_verdict: str = "",
) -> RouteCandidate:
    return RouteCandidate(
        entry_file=entry_file,
        entry_line=entry_line,
        sink_file=sink_file,
        sink_line=sink_line,
        pass_index=pass_index,
        model=model,
        relation_status=relation_status,
        guard_verdict=guard_verdict,
    )


def test_single_route_is_a_stable_ordering_of_its_own_candidates() -> None:
    ranking = RouteRanking(
        route="A",
        candidates=(
            _cand("api/routes.py", 4, "core/sink.py", 5),
            _cand("core/service.py", 3, "core/sink.py", 5),
        ),
    )
    fused = fuse_rankings([ranking])
    assert [item.coordinates for item in fused] == [
        ("api/routes.py", 4, "core/sink.py", 5),
        ("core/service.py", 3, "core/sink.py", 5),
    ]
    assert fused[0].score > fused[1].score
    assert fused[0].cross_route is False
    assert fused[0].cross_pass is False


def test_two_passes_within_five_lines_are_one_location() -> None:
    """The ±5 window is the evaluator's own notion of "same location"."""
    pass1 = RouteRanking(
        route="A", pass_index=1,
        candidates=(_cand("api/routes.py", 4, "core/sink.py", 5, pass_index=1),),
    )
    pass2 = RouteRanking(
        route="A", pass_index=2,
        candidates=(_cand("api/routes.py", 8, "core/sink.py", 2, pass_index=2),),
    )
    clusters = cluster_candidates([pass1, pass2], tolerance=5)
    assert len(clusters) == 1
    assert len(clusters[0].members) == 2

    fused = fuse_rankings([pass1, pass2])
    assert len(fused) == 1
    assert fused[0].cross_pass is True
    assert fused[0].passes == (1, 2)

    # And 6 lines apart is a different location, so fusion never over-merges.
    far = RouteRanking(
        route="A", pass_index=2,
        candidates=(_cand("api/routes.py", 11, "core/sink.py", 16, pass_index=2),),
    )
    assert len(cluster_candidates([pass1, far], tolerance=5)) == 2


def test_cross_pass_consensus_reaches_rank_one() -> None:
    """A pair both passes found must outrank a pair only one pass found."""
    pass1 = RouteRanking(
        route="A", pass_index=1, model="deepseek-v4-flash",
        candidates=(
            _cand("api/decoy1.py", 10, "core/decoy1.py", 20, pass_index=1),
            _cand("api/shared.py", 12, "core/shared_sink.py", 30, pass_index=1),
        ),
    )
    pass2 = RouteRanking(
        route="B", pass_index=2, model="qwen3.8-27b",
        candidates=(
            _cand("api/decoy2.py", 5, "core/decoy2.py", 6, pass_index=2),
            _cand("api/shared.py", 14, "core/shared_sink.py", 32, pass_index=2),
        ),
    )
    fused = fuse_rankings([pass1, pass2])
    top = fused[0]
    assert top.entry_file == "api/shared.py"
    assert top.cross_route is True
    assert top.cross_pass is True
    assert set(top.routes) == {"A", "B"}
    assert top.ranks == {"A": 2, "B": 2}
    # The consensus bonus is what lifts it above the two rank-1 decoys.
    assert top.components["cross_pass"] > 0.0
    assert top.components["consensus"] > 0.0


def test_sliced_path_and_unguarded_verdict_add_deterministic_weight() -> None:
    plain = RouteRanking(
        route="A",
        candidates=(_cand("api/a.py", 3, "core/a_sink.py", 9),),
    )
    sliced = RouteRanking(
        route="A",
        candidates=(
            _cand("api/b.py", 3, "core/b_sink.py", 9, relation_status="sliced"),
            _cand("api/c.py", 3, "core/c_sink.py", 9, guard_verdict="unguarded"),
        ),
    )
    fused = fuse_rankings([plain, sliced])
    by_file = {item.entry_file: item for item in fused}
    assert by_file["api/b.py"].components["sliced"] > 0.0
    assert by_file["api/b.py"].relation_status == "sliced"
    assert by_file["api/c.py"].components["unguarded"] > 0.0
    assert by_file["api/c.py"].guard_verdict == "unguarded"
    # Neither bonus applies to the plain candidate, so its score stays minimal.
    assert by_file["api/a.py"].components["sliced"] == 0.0
    assert by_file["api/a.py"].components["unguarded"] == 0.0


def test_max_findings_truncates_after_sorting_not_before() -> None:
    ranking = RouteRanking(
        route="A",
        candidates=tuple(
            _cand(f"api/f{i}.py", i + 1, f"core/s{i}.py", i + 1) for i in range(8)
        ),
    )
    fused = fuse_rankings([ranking], max_findings=3)
    assert len(fused) == 3
    assert [item.entry_line for item in fused] == [1, 2, 3]


def test_telemetry_counts_routes_clusters_and_cross_pass() -> None:
    pass1 = RouteRanking(
        route="A", pass_index=1, model="m1",
        candidates=(_cand("api/routes.py", 4, "core/sink.py", 5, pass_index=1),),
    )
    pass2 = RouteRanking(
        route="B", pass_index=2, model="m2",
        candidates=(
            _cand("api/routes.py", 5, "core/sink.py", 6, pass_index=2),
            _cand("api/other.py", 9, "core/other.py", 11, pass_index=2),
        ),
    )
    rankings = [pass1, pass2]
    fused = fuse_rankings(rankings)
    telemetry = fusion_telemetry(rankings, fused)
    assert telemetry["schema"] == ENSEMBLE_FUSION_SCHEMA
    assert telemetry["clusters"] == 2
    assert telemetry["cross_route_clusters"] == 1
    assert telemetry["cross_pass_clusters"] == 1
    assert telemetry["passes"] == [1, 2]
    assert [row["model"] for row in telemetry["routes"]] == ["m1", "m2"]
    assert len(telemetry["top"]) == 2


def test_fusion_accepts_light_mappings_and_drops_invalid_entries() -> None:
    fused = fuse_rankings([
        {
            "route": "A",
            "pass_index": 1,
            "candidates": [
                {"entry_file": "a.py", "entry_line": 2, "sink_file": "s.py", "sink_line": 4},
                {"entry_file": "", "entry_line": 0, "sink_file": "s.py", "sink_line": 4},
                {"entry_line": "not-a-number"},
            ],
        },
    ])
    assert len(fused) == 1
    assert fused[0].coordinates == ("a.py", 2, "s.py", 4)