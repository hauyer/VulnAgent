"""Learned white-box mutator (Snowplow-style).

Uses historical coverage data to predict which mutations yield new coverage.

WP6 CONVERGENCE NOTE: research prototype only. The scoring key uses Python's
nondeterministic ``hash()``, so outcomes differ across process restarts, and no
production caller wires this into a campaign. The authoritative offline
mutating round is :mod:`vulnagent.research.mutator_corpus` (bounded-repair
``mutate(bytes)``, SHA-256 corpus identity, multi-criterion keep) owned per run
by :class:`vulnagent.research.run_campaign.CampaignSession`. Kept here for its
existing unit tests; do not build new campaigns on this class.
"""

from __future__ import annotations

import random
from dataclasses import dataclass

__all__ = ["MutationScore", "LearnedMutator"]


@dataclass(frozen=True, slots=True)
class MutationScore:
    input_hash: str
    mutation_op: str
    predicted_gain: float


class LearnedMutator:
    """Score mutations based on historical coverage gain."""

    MUTATION_OPS = ("bit_flip", "byte_flip", "arith_add", "overwrite", "insert")

    def __init__(self):
        self.history: dict[str, float] = {}

    def record_outcome(self, mutation_op: str, input_text: str, new_edges: int) -> None:
        """Record how many new edges a mutation produced."""
        key = f"{mutation_op}:{hash(input_text) % 1000}"
        self.history[key] = float(new_edges)

    def score(self, mutation_op: str, input_text: str) -> MutationScore:
        """Predict coverage gain for a mutation."""
        key = f"{mutation_op}:{hash(input_text) % 1000}"
        base = self.history.get(key, 1.0)
        noise = random.uniform(-0.2, 0.2)
        return MutationScore(
            input_hash=str(hash(input_text) % 1000),
            mutation_op=mutation_op,
            predicted_gain=round(base + noise, 3),
        )

    def best_mutation(self, input_text: str) -> str:
        """Pick the mutation operation with highest predicted gain."""
        scores = [(op, self.score(op, input_text).predicted_gain) for op in self.MUTATION_OPS]
        return max(scores, key=lambda x: x[1])[0]
