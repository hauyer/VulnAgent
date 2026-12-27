"""Coverage-guided seed ranking tests."""

from __future__ import annotations

from vulnagent.research.coverage_seed import SeedScore, rank_seeds


class TestCoverageSeed:
    def test_ranks_by_new_edges(self) -> None:
        seeds = [
            SeedScore("seed-a", 5, 100),
            SeedScore("seed-b", 20, 100),
            SeedScore("seed-c", 10, 100),
        ]
        ranked = rank_seeds(seeds)
        assert ranked[0].seed_text == "seed-b"
        assert ranked[-1].seed_text == "seed-a"
