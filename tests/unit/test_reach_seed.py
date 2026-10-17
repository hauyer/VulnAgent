"""Stage II-4: reachability-driven seed tests."""

from __future__ import annotations

from vulnagent.research.reach_seed import derive_reach_seeds
from vulnagent.research.reachability import ReachChain


class TestReachSeed:
    def test_seed_carries_all_branch_tokens(self) -> None:
        chain = ReachChain(
            entry="main",
            path=("main", "parse", "strcpy"),
            sink="strcpy",
        )
        seeds = derive_reach_seeds(
            chain,
            key_features={"main": ("start",), "parse": ("key",)},
        )
        assert len(seeds) == 1
        seed = seeds[0]
        assert "start" in seed.seed_text
        assert "key" in seed.seed_text
        # Seed is a valid JSON object.
        import json
        json.loads(seed.seed_text)

    def test_expected_to_reach_covers_chain(self) -> None:
        chain = ReachChain(
            entry="e", path=("e", "a", "sink"), sink="sink",
        )
        seeds = derive_reach_seeds(chain, key_features={})
        assert seeds[0].expected_to_reach == ("e", "a", "sink")

    def test_no_features_gives_skeleton_seed(self) -> None:
        chain = ReachChain(entry="e", path=("e", "sink"), sink="sink")
        seeds = derive_reach_seeds(chain, key_features={})
        import json
        json.loads(seeds[0].seed_text)
