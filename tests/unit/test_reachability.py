"""Stage II-2 (P0-2 corrected): reachability chain tests.

P0-2: empty entry points -> unknown (not unreachable); reachable_chains now
returns (chains, truncated); classify uses "unknown" not "statically_unreachable".
"""

from __future__ import annotations

from vulnagent.research.program_model import ProgramMap, RepoSnapshot
from vulnagent.research.reachability import classify_reachable, reachable_chains


def _pm(call_graph: dict[str, tuple[str, ...]], entry_points: list[dict]) -> ProgramMap:
    return ProgramMap(
        snapshot=RepoSnapshot(
            snapshot_id="s", project_identity="t", commit="", target_dir=".",
        ),
        call_graph=call_graph,
        entry_points=tuple(entry_points),
    )


class TestReachability:
    def test_finds_entry_to_sink_chain(self) -> None:
        pm = _pm(
            call_graph={"main": ("a",), "a": ("b",), "b": ("sink",)},
            entry_points=[{"name": "main"}],
        )
        chains, truncated = reachable_chains(pm, sinks={"sink"})
        assert len(chains) >= 1
        assert chains[0].path == ("main", "a", "b", "sink")
        assert chains[0].sink == "sink"
        assert truncated is False

    def test_diamond_gives_two_chains(self) -> None:
        pm = _pm(
            call_graph={"entry": ("a", "b"), "a": ("sink",), "b": ("sink",)},
            entry_points=[{"name": "entry"}],
        )
        chains, _ = reachable_chains(pm, sinks={"sink"})
        assert len(chains) == 2
        paths = {c.path for c in chains}
        assert ("entry", "a", "sink") in paths
        assert ("entry", "b", "sink") in paths

    def test_no_entry_is_unknown_not_unreachable(self) -> None:
        pm = _pm(call_graph={"main": ("a",)}, entry_points=[])
        out = classify_reachable(pm, sinks={"sink"})
        assert "sink" in out["unknown"]
        assert out["reachable"] == []
        assert "no entry" in out["reason"]

    def test_covered_sink_not_flagged_uncalled(self) -> None:
        pm = _pm(
            call_graph={"main": ("sink",)},
            entry_points=[{"name": "main"}],
        )
        out = classify_reachable(pm, sinks={"sink"}, covered={"sink"})
        assert "sink" in out["reachable"]
        assert "sink" not in out["reachable_uncalled"]

    def test_coverage_unknown_does_not_claim_uncalled(self) -> None:
        pm = _pm(
            call_graph={"main": ("sink",)},
            entry_points=[{"name": "main"}],
        )
        out = classify_reachable(pm, sinks={"sink"}, covered=None)
        assert "sink" in out["reachable"]
        assert out["reachable_uncalled"] == []

    def test_cycle_does_not_explode(self) -> None:
        pm = _pm(
            call_graph={"a": ("b",), "b": ("a", "sink"), "sink": ()},
            entry_points=[{"name": "a"}],
        )
        chains, _ = reachable_chains(pm, sinks={"sink"})
        assert any(c.sink == "sink" for c in chains)

    def test_path_bound_truncates(self) -> None:
        # A wide diamond with many paths hits the bound and reports truncated.
        cg: dict[str, tuple[str, ...]] = {"entry": tuple(f"f{i}" for i in range(20))}
        for i in range(20):
            cg[f"f{i}"] = ("sink",)
        pm = _pm(cg, entry_points=[{"name": "entry"}])
        chains, truncated = reachable_chains(pm, sinks={"sink"}, max_paths_per_entry=3)
        assert len(chains) <= 3
        assert truncated is True
