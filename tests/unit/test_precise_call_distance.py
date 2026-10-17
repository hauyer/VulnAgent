"""Precise call distance tests."""

from __future__ import annotations

from vulnagent.research.precise_call_distance import PreciseCallDistance


class TestPreciseCallDistance:
    def test_bfs_distance(self) -> None:
        pcd = PreciseCallDistance()
        cg = {"main": ("parse",), "parse": ("strcpy",), "strcpy": ()}
        assert pcd.compute_distance(cg, "main", "strcpy") == 2
        assert pcd.compute_distance(cg, "main", "parse") == 1

    def test_unreachable_returns_none(self) -> None:
        pcd = PreciseCallDistance()
        cg = {"main": ("parse",), "parse": ()}
        assert pcd.compute_distance(cg, "main", "system") is None

    def test_refines_virtual_calls(self) -> None:
        pcd = PreciseCallDistance()
        cg = {"main": ("process",)}
        virtual = {"process": ("strcpy", "malloc")}
        refined = pcd.refine_call_graph(cg, virtual)
        assert "strcpy" in refined["process"]
