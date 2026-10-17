"""Stage V-2: energy scheduler tests."""

from __future__ import annotations

from vulnagent.research.energy_scheduler import FaceProfile, allocate_budget


class TestEnergyScheduler:
    def test_budget_sums_to_total(self) -> None:
        faces = [
            FaceProfile("cjson", uncovered_sink_count=3, complexity_score=120),
            FaceProfile("yajl", uncovered_sink_count=1, complexity_score=40),
        ]
        alloc = allocate_budget(faces, total_seconds=600)
        assert sum(alloc.values()) == 600

    def test_more_sinks_get_more_budget(self) -> None:
        faces = [
            FaceProfile("deep", uncovered_sink_count=5, complexity_score=200),
            FaceProfile("shallow", uncovered_sink_count=1, complexity_score=20),
        ]
        alloc = allocate_budget(faces, total_seconds=600)
        assert alloc["deep"] > alloc["shallow"]

    def test_stalling_face_is_penalized(self) -> None:
        faces = [
            FaceProfile("deep", uncovered_sink_count=5, complexity_score=200),
            FaceProfile("shallow", uncovered_sink_count=1, complexity_score=20),
        ]
        alloc = allocate_budget(
            faces, total_seconds=600, stalling={"deep"}
        )
        # Even penalized, deep may still win; check the penalty moved weight.
        alloc_no_penalty = allocate_budget(faces, total_seconds=600)
        assert alloc["deep"] < alloc_no_penalty["deep"]

    def test_empty_faces_returns_empty(self) -> None:
        assert allocate_budget([], total_seconds=100) == {}
