"""Stage coverage-guided seed: prioritize seeds that reach new edges.

After a fuzz round, the coverage feedback tells us which seeds covered new
edges. This module ranks seeds by their coverage gain so the next round keeps
the productive ones and drops the rest.

WP6 CONVERGENCE NOTE: superseded ranking helper. Productive-seed identity now
lives in :class:`vulnagent.research.mutator_corpus.CorpusStore` — its
``productive`` flag and :meth:`effective_ancestors` record which seeds ever
contributed coverage, with parent hash and coverage set, instead of a bare
new-edge integer. Kept for its existing unit tests.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["SeedScore", "rank_seeds"]


@dataclass(frozen=True, slots=True)
class SeedScore:
    seed_text: str
    new_edges: int
    total_edges: int


def rank_seeds(scores: list[SeedScore]) -> list[SeedScore]:
    """Rank seeds by new-edge contribution (descending)."""
    return sorted(scores, key=lambda s: s.new_edges, reverse=True)
